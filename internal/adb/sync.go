package adb

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Sync file transfer for single files (bulk trees go over exec:tar).

const maxSyncMetaLen = 1 << 20 // 1 MiB cap on sync FAIL messages and DENT names

func syncConn(ctx context.Context, c *Client, serial string) (net.Conn, func() bool, error) {
	conn, err := c.transport(ctx, serial)
	if err != nil {
		return nil, nil, err
	}
	stopHandshake := bindConn(ctx, conn, c.opTimeout())
	err = request(conn, "sync:")
	stopHandshake()
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	clearHandshakeDeadline(ctx, conn)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return conn, stop, nil
}

func writeSyncReq(conn net.Conn, id string, arg string) error {
	buf := make([]byte, 8+len(arg))
	copy(buf[0:4], id)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(arg)))
	copy(buf[8:], arg)
	_, err := conn.Write(buf)
	return err
}

func readSyncStatus(conn net.Conn) (string, error) {
	var id [4]byte
	if _, err := io.ReadFull(conn, id[:]); err != nil {
		return "", err
	}
	return string(id[:]), nil
}

func readSyncFailMsg(conn net.Conn, n uint32) string {
	if n > maxSyncMetaLen {
		_, _ = io.CopyN(io.Discard, conn, int64(n))
		return fmt.Sprintf("message too large (%d bytes)", n)
	}
	msg := make([]byte, n)
	_, _ = io.ReadFull(conn, msg)
	return strings.TrimSpace(string(msg))
}

// SyncSend writes one file to the device with the given mode.
func (c *Client) SyncSend(ctx context.Context, serial, remotePath string, mode uint32, r io.Reader) error {
	conn, stop, err := syncConn(ctx, c, serial)
	if err != nil {
		return err
	}
	defer stop()
	defer conn.Close()
	// SEND arg is "path,mode".
	if err := writeSyncReq(conn, "SEND", fmt.Sprintf("%s,%d", remotePath, mode)); err != nil {
		return err
	}
	// Single contiguous buffer [DATA (4) | len (4) | payload (<= 64 KiB)]
	// avoids 3 TCP writes per chunk and loopback delayed-ACK stalls.
	buf := make([]byte, 8+(64<<10))
	copy(buf[0:4], "DATA")
	for {
		n, rerr := r.Read(buf[8:])
		if n > 0 {
			binary.LittleEndian.PutUint32(buf[4:8], uint32(n))
			if _, err := conn.Write(buf[:8+n]); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	// DONE + mtime in one write.
	var done [8]byte
	copy(done[0:4], "DONE")
	binary.LittleEndian.PutUint32(done[4:8], uint32(time.Now().Unix()))
	if _, err := conn.Write(done[:]); err != nil {
		return err
	}
	status, err := readSyncStatus(conn)
	if err != nil {
		return err
	}
	switch status {
	case "OKAY":
		var skip [4]byte
		_, _ = io.ReadFull(conn, skip[:])
		return nil
	case "FAIL":
		var lb [4]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return err
		}
		return fmt.Errorf("adb sync send %s: %s", remotePath, readSyncFailMsg(conn, binary.LittleEndian.Uint32(lb[:])))
	default:
		return fmt.Errorf("adb sync send: status %q", status)
	}
}

// SyncRecv reads one file from the device into w.
func (c *Client) SyncRecv(ctx context.Context, serial, remotePath string, w io.Writer) (int64, error) {
	conn, stop, err := syncConn(ctx, c, serial)
	if err != nil {
		return 0, err
	}
	defer stop()
	defer conn.Close()
	if err := writeSyncReq(conn, "RECV", remotePath); err != nil {
		return 0, err
	}
	var total int64
	for {
		status, err := readSyncStatus(conn)
		if err != nil {
			return total, err
		}
		var lb [4]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return total, err
		}
		n := binary.LittleEndian.Uint32(lb[:])
		switch status {
		case "DATA":
			written, err := io.CopyN(w, conn, int64(n))
			total += written
			if err != nil {
				return total, err
			}
		case "DONE":
			return total, nil
		case "FAIL":
			return total, fmt.Errorf("adb sync recv %s: %s", remotePath, readSyncFailMsg(conn, n))
		default:
			return total, fmt.Errorf("adb sync recv: status %q", status)
		}
	}
}

// DirEntry is one sync LIST row.
type DirEntry struct {
	Mode uint32
	Size uint32
	Time uint32
	Name string
}

// SyncList lists a device directory.
func (c *Client) SyncList(ctx context.Context, serial, remoteDir string) ([]DirEntry, error) {
	conn, stop, err := syncConn(ctx, c, serial)
	if err != nil {
		return nil, err
	}
	defer stop()
	defer conn.Close()
	if err := writeSyncReq(conn, "LIST", remoteDir); err != nil {
		return nil, err
	}
	var out []DirEntry
	for {
		status, err := readSyncStatus(conn)
		if err != nil {
			return nil, err
		}
		if status == "DONE" {
			var skip [16]byte
			_, _ = io.ReadFull(conn, skip[:])
			return out, nil
		}
		if status == "FAIL" {
			var lb [4]byte
			if _, err := io.ReadFull(conn, lb[:]); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("adb sync list %s: %s", remoteDir, readSyncFailMsg(conn, binary.LittleEndian.Uint32(lb[:])))
		}
		if status != "DENT" {
			return nil, fmt.Errorf("adb sync list: status %q", status)
		}
		var fields [16]byte // mode, size, time, nameLen (uint32le each)
		if _, err := io.ReadFull(conn, fields[:]); err != nil {
			return nil, err
		}
		nameLen := binary.LittleEndian.Uint32(fields[12:16])
		if nameLen > maxSyncMetaLen {
			return nil, fmt.Errorf("adb sync list %s: entry name too large (%d bytes)", remoteDir, nameLen)
		}
		name := make([]byte, nameLen)
		if _, err := io.ReadFull(conn, name); err != nil {
			return nil, err
		}
		out = append(out, DirEntry{
			Mode: binary.LittleEndian.Uint32(fields[0:4]),
			Size: binary.LittleEndian.Uint32(fields[4:8]),
			Time: binary.LittleEndian.Uint32(fields[8:12]),
			Name: string(name),
		})
	}
}
