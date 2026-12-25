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

func certificate() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		broken("%v", err)
	}
	who := pkix.Name{CommonName: "lab.example.internal", Organization: []string{"Example"}}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: who, Issuer: who, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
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
		cert := certificate()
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
	default:
		broken("there is no device %q", role)
	}
	fmt.Println("ready")
	for {
		time.Sleep(time.Hour)
	}
}
