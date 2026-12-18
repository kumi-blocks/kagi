// Package dnstest is a DNS server over UDP that answers the TXT records a test gives it, and NXDOMAIN otherwise.
package dnstest

import (
	"net"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

type Server struct {
	Addr    string
	conn    net.PacketConn
	mu      sync.Mutex
	records map[string][]string
}

// Start listens on a free local port until the test ends.
func Start(t testing.TB) *Server {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: conn.LocalAddr().String(), conn: conn, records: map[string][]string{}}
	go s.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return s
}

// SetTXT replaces the TXT records of the name; none removes it.
func (s *Server) SetTXT(name string, values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[normalizeName(name)] = values
}

func (s *Server) serve() {
	buf := make([]byte, 1500)
	for {
		n, addr, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if answer, err := s.buildAnswer(buf[:n]); err == nil {
			_, _ = s.conn.WriteTo(answer, addr)
		}
	}
}

func (s *Server) buildAnswer(query []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	question, err := parser.Question()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	values, found := s.records[normalizeName(question.Name.String())]
	s.mu.Unlock()
	header.Response, header.Authoritative, header.RCode = true, true, dnsmessage.RCodeSuccess
	if !found || len(values) == 0 {
		header.RCode = dnsmessage.RCodeNameError
	}
	builder := dnsmessage.NewBuilder(nil, header)
	builder.EnableCompression()
	if err = builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err = builder.Question(question); err != nil {
		return nil, err
	}
	if err = builder.StartAnswers(); err != nil {
		return nil, err
	}
	if question.Type == dnsmessage.TypeTXT {
		for _, value := range values {
			resource := dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 1}
			if err = builder.TXTResource(resource, dnsmessage.TXTResource{TXT: []string{value}}); err != nil {
				return nil, err
			}
		}
	}
	return builder.Finish()
}

func normalizeName(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }
