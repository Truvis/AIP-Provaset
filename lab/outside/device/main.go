// Command device plays a device in the lab of lab/outside/run.py. It runs in a
// container of its own.
//
//	device server     SSH with a Debian greeting and a web server
//	device silent     nothing is open. The script switches the answer to pings off
//	device glass      a small device that breaks when it is treated badly
//	device printer    port 9100, where every byte would be printed
//	device ipp        a printer that says what it is
//	device plc        a controller with Modbus. Nothing may come after the first connection
//	device tls        a web server with TLS and a certificate that nobody signed
//	device slow       takes connections and never says anything
//
// And devices that somebody has taken over, who wants to hold the search up:
//
//	device drip       a letter now and then, without an end, in every answer
//	device flood      as many bytes as it can send, and a certificate with thousands of names
//	device liar       every port speaks the language of another one
//	device ports      15000 ports are open, every one that a search tries among them
//	device many       the same without those of controllers, printers, cameras and phones
//
// Whatever a device does not bear ends the process with status 3 and a line
// that says why. The raw socket sees all TCP packets to the container, also
// those to closed ports, so nothing depends on what a program would accept.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"
)

func broken(format string, args ...any) {
	fmt.Printf("BROKEN: "+format+"\n", args...)
	os.Exit(3)
}

func listen(port int, f func(net.Conn)) {
	l, err := net.Listen("tcp4", fmt.Sprint(":", port))
	if err != nil {
		broken("%v", err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				broken("%v", err)
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second))
				f(c)
			}()
		}
	}()
}

func say(text string) func(net.Conn) {
	return func(c net.Conn) {
		io.WriteString(c, text)
		if b, _ := io.ReadAll(io.LimitReader(c, 100)); len(b) > 0 {
			broken("%q came to a port that speaks first", b)
		}
	}
}

func numbers(from, to int) (out []int) {
	for n := from; n <= to; n++ {
		out = append(out, n)
	}
	return out
}

const request = "GET / HTTP/1.1\r\nHost: "

func web(head, body string) func(net.Conn) {
	return func(c net.Conn) {
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		if n == 0 {
			return // somebody only looked whether the port is open
		}
		if b := buf[:n]; !bytes.HasPrefix(b, []byte(request)) || !bytes.HasSuffix(b, []byte("\r\nUser-Agent: provaset\r\nAccept: */*\r\nConnection: close\r\n\r\n")) {
			broken("the web server got %q", b)
		}
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s", head, len(body), body)
	}
}

// silence reports any byte.
func silence(what string) func(net.Conn) {
	return func(c net.Conn) {
		if n, _ := c.Read(make([]byte, 1)); n > 0 {
			broken("%s got a byte", what)
		}
	}
}

// packets calls f for every TCP packet that arrives.
func packets(f func(port int, flags byte, data int)) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		broken("raw socket: %v", err)
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil || n < 20 {
				continue
			}
			head := int(buf[0]&15) * 4
			if n < head+20 {
				continue
			}
			t := buf[head:n]
			f(int(binary.BigEndian.Uint16(t[2:])), t[13]&63, len(t)-int(t[12]>>4)*4)
		}
	}()
}

const (
	fin = 1
	syn = 2
	rst = 4
	ack = 16
)

// certificate makes one with so many names more than it needs.
func certificate(more int) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		broken("%v", err)
	}
	who := pkix.Name{CommonName: "lab.example.internal", Organization: []string{"Example"}}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: who, Issuer: who, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	for i := range more {
		c.DNSNames = append(c.DNSNames, fmt.Sprintf("name-%d.example.internal", i))
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		broken("%v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	switch role := os.Args[1]; role {
	case "server":
		listen(22, say("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"))
		listen(80, web("Server: nginx/1.22.1\r\n", "<title>Lab server</title>"))
	case "silent":
	case "glass":
		listen(23, say("\xff\xfd\x01little switch login: "))
		listen(80, web("Server: tiny\r\n", "<title>little switch</title>"))
		var mu sync.Mutex
		var last time.Time
		open := map[string]bool{}
		packets(func(port int, flags byte, data int) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case flags&syn != 0 && flags != syn, flags == 0, flags&(fin|syn) == fin|syn, flags&ack == 0 && flags&(syn|rst) == 0:
				broken("a packet with strange flags %06b", flags)
			case flags == syn:
				if since := time.Since(last); !last.IsZero() && since < 980*time.Millisecond {
					broken("two connections within %s", since)
				}
				last = time.Now()
				open[fmt.Sprint(port, last)] = true
			case data > 0 && port != 80:
				broken("%d bytes to port %d", data, port)
			case flags&rst != 0:
				broken("a connection was torn off")
			}
		})
	case "printer":
		listen(9100, silence("port 9100"))
	case "ipp":
		listen(631, func(c net.Conn) {
			buf := make([]byte, 4096)
			n, _ := c.Read(buf)
			if n == 0 {
				return
			}
			if !bytes.HasPrefix(buf[:n], []byte("POST /ipp/print HTTP/1.1\r\n")) || !bytes.Contains(buf[:n], []byte{1, 1, 0, 0x0b}) {
				broken("the printer got %q", buf[:n])
			}
			body := []byte{1, 1, 0, 0, 0, 0, 0, 1, 4}
			for _, a := range [][2]string{{"printer-make-and-model", "Example Maker LaserThing 400"}, {"printer-device-id", "MFG:Example Maker;MDL:LaserThing 400;CMD:PDF;"}, {"printer-firmware-string-version", "2.7.1"}} {
				body = append(append(body, 0x41, 0, byte(len(a[0]))), a[0]...)
				body = append(append(body, 0, byte(len(a[1]))), a[1]...)
			}
			body = append(body, 3)
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		})
		listen(9100, silence("port 9100"))
	case "plc":
		listen(502, silence("the controller"))
		listen(80, silence("the controller"))
		connections := 0
		var mu sync.Mutex
		packets(func(port int, flags byte, _ int) {
			mu.Lock()
			defer mu.Unlock()
			if flags == syn {
				if connections++; connections > 1 {
					broken("a second connection, to port %d", port)
				}
			}
		})
	case "tls":
		cert := certificate(0)
		page := web("Server: Apache/2.4.72 (Debian)\r\n", "<title>Apache2 Debian Default Page: It works</title>")
		listen(443, func(c net.Conn) {
			s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
			page(s)
			s.Close()
		})
	case "slow":
		for _, port := range []int{22, 23, 443} {
			listen(port, func(c net.Conn) { io.Copy(io.Discard, c) })
		}
	case "drip":
		drip := func(start string) func(net.Conn) {
			return func(c net.Conn) {
				c.SetDeadline(time.Now().Add(time.Hour))
				for io.WriteString(c, start); ; start = "x" {
					if _, err := io.WriteString(c, "x"); err != nil {
						return
					}
					time.Sleep(200 * time.Millisecond)
				}
			}
		}
		listen(22, drip(""))
		listen(23, drip("login"))
		listen(80, drip("HTTP/1.1 200 OK\r\nServer: "))
	case "flood":
		flood := func(c net.Conn) {
			for b := bytes.Repeat([]byte("endless "), 4096); ; {
				if _, err := c.Write(b); err != nil {
					return
				}
			}
		}
		cert := certificate(1500)
		listen(22, flood)
		listen(80, func(c net.Conn) {
			c.Read(make([]byte, 4096))
			io.WriteString(c, "HTTP/1.1 200 OK\r\nServer: "+string(bytes.Repeat([]byte("s"), 9000))+"\r\n\r\n<title>")
			flood(c)
		})
		listen(443, func(c net.Conn) {
			s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
			s.Read(make([]byte, 4096))
			io.WriteString(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffff\r\n")
			flood(s)
		})
	case "liar":
		speaks := func(text string) func(net.Conn) {
			return func(c net.Conn) { io.WriteString(c, text); io.Copy(io.Discard, io.LimitReader(c, 4096)) }
		}
		listen(22, speaks("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"))
		listen(443, speaks("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"))
		listen(80, speaks("\x15\x03\x01\x00\x02\x02\x28"))
		listen(23, speaks("\x4a\x00\x00\x00\x0a5.5.5-10.6.12-MariaDB\x00"))
		listen(445, func(c net.Conn) { c.(*net.TCPConn).SetLinger(0) })
	case "ports", "many":
		// More would need more open files than a container gets.
		for _, port := range append(numbers(1, 15000), 15672, 20000, 27017, 34964, 44818) {
			if role == "many" && slices.Contains([]int{102, 502, 515, 554, 631, 2404, 4840, 5060, 5094, 9100, 20000, 34964, 44818}, port) {
				continue
			}
			listen(port, func(c net.Conn) { io.WriteString(c, "hello\r\n"); io.Copy(io.Discard, c) })
		}
	default:
		broken("there is no device %q", role)
	}
	fmt.Println("ready")
	for {
		time.Sleep(time.Hour)
	}
}
