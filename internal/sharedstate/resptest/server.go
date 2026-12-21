// Package resptest provides an in-process fake RESP2 server (over net.Pipe) implementing the
// small command subset used by sharedstate. It lets unit tests exercise the real Redis client
// code path and simulate multiple gateway replicas sharing one Redis without network access.
// Real-server coverage lives in the integration suite (go test -tags integration).
package resptest

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

type entry struct {
	val     string
	expires time.Time
}

// Server is a fake Redis shared by every connection obtained from Dial.
type Server struct {
	mu   sync.Mutex
	data map[string]entry
}

func New() *Server { return &Server{data: make(map[string]entry)} }

// Dial returns a client conn whose peer is served by this fake server.
func (s *Server) Dial(_ context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	go s.serve(server)
	return client, nil
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	rd := bufio.NewReader(c)
	for {
		args, err := readCmd(rd)
		if err != nil {
			return
		}
		if _, err := c.Write([]byte(s.exec(args))); err != nil {
			return
		}
	}
}

func readCmd(rd *bufio.Reader) ([]string, error) {
	line, err := rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("bad request %q", line)
	}
	n, _ := strconv.Atoi(line[1:])
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := rd.ReadString('\n')
		if err != nil {
			return nil, err
		}
		l, _ := strconv.Atoi(strings.TrimRight(hdr, "\r\n")[1:])
		buf := make([]byte, l+2)
		if _, err := io.ReadFull(rd, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:l]))
	}
	return args, nil
}

func bulk(s string) string { return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s) }

func (s *Server) live(k string) (entry, bool) {
	e, ok := s.data[k]
	if ok && !e.expires.IsZero() && time.Now().After(e.expires) {
		delete(s.data, k)
		return entry{}, false
	}
	return e, ok
}

func (s *Server) exec(a []string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch strings.ToUpper(a[0]) {
	case "AUTH", "SELECT":
		return "+OK\r\n"
	case "INCRBY":
		e, _ := s.live(a[1])
		cur, _ := strconv.ParseInt(e.val, 10, 64)
		d, _ := strconv.ParseInt(a[2], 10, 64)
		cur += d
		e.val = strconv.FormatInt(cur, 10)
		s.data[a[1]] = e
		return fmt.Sprintf(":%d\r\n", cur)
	case "PEXPIRE":
		e, ok := s.live(a[1])
		if !ok {
			return ":0\r\n"
		}
		ms, _ := strconv.ParseInt(a[2], 10, 64)
		e.expires = time.Now().Add(time.Duration(ms) * time.Millisecond)
		s.data[a[1]] = e
		return ":1\r\n"
	case "GET":
		e, ok := s.live(a[1])
		if !ok {
			return "$-1\r\n"
		}
		return bulk(e.val)
	case "SET":
		e := entry{val: a[2]}
		if len(a) >= 5 && strings.EqualFold(a[3], "PX") {
			ms, _ := strconv.ParseInt(a[4], 10, 64)
			e.expires = time.Now().Add(time.Duration(ms) * time.Millisecond)
		}
		s.data[a[1]] = e
		return "+OK\r\n"
	case "DEL":
		n := 0
		for _, k := range a[1:] {
			if _, ok := s.live(k); ok {
				delete(s.data, k)
				n++
			}
		}
		return fmt.Sprintf(":%d\r\n", n)
	case "SCAN":
		pattern := "*"
		for i := 2; i+1 < len(a); i++ {
			if strings.EqualFold(a[i], "MATCH") {
				pattern = a[i+1]
			}
		}
		var keys []string
		for k := range s.data {
			if _, ok := s.live(k); ok {
				if m, _ := path.Match(pattern, k); m {
					keys = append(keys, k)
				}
			}
		}
		var b strings.Builder
		fmt.Fprintf(&b, "*2\r\n%s*%d\r\n", bulk("0"), len(keys))
		for _, k := range keys {
			b.WriteString(bulk(k))
		}
		return b.String()
	}
	return "-ERR unknown command\r\n"
}
