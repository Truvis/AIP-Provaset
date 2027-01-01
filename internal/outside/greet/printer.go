package greet

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
)

// The question to a printer is the operation Get-Printer-Attributes of the
// Internet Printing Protocol (RFC 8011 section 4.2.5, encoding RFC 8010). It
// reads and prints nothing. Port 9100 and port 515 never get a byte: whatever
// arrives there is printed.
const getPrinterAttributes = 0x000b

// What a printer is asked for. printer-name, printer-info and printer-location
// are left out: people write their own names and rooms there.
var printerAttributes = []string{"printer-make-and-model", "printer-uuid", "printer-firmware-name", "printer-firmware-string-version", "printer-device-id"}

func printerRequest(to netip.AddrPort) []byte {
	var b bytes.Buffer
	put := func(tag byte, name, value string) {
		b.WriteByte(tag)
		binary.Write(&b, binary.BigEndian, uint16(len(name)))
		b.WriteString(name)
		binary.Write(&b, binary.BigEndian, uint16(len(value)))
		b.WriteString(value)
	}
	b.Write([]byte{1, 1, getPrinterAttributes >> 8, getPrinterAttributes & 0xff, 0, 0, 0, 1})
	b.WriteByte(1) // operation attributes
	put(0x47, "attributes-charset", "utf-8")
	put(0x48, "attributes-natural-language", "en")
	put(0x45, "printer-uri", "ipp://"+hostHeader(to)+"/ipp/print")
	for i, a := range printerAttributes {
		name := ""
		if i == 0 {
			name = "requested-attributes"
		}
		put(0x44, name, a)
	}
	b.WriteByte(3) // end
	return append([]byte("POST /ipp/print HTTP/1.1\r\nHost: "+hostHeader(to)+"\r\nUser-Agent: "+Agent+"\r\nContent-Type: application/ipp\r\nContent-Length: "+fmt.Sprint(b.Len())+"\r\nConnection: close\r\n\r\n"), b.Bytes()...)
}

func decodePrinter(b []byte) map[string]string {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBytes))
	out := map[string]string{"status": fmt.Sprint(resp.StatusCode), "server": resp.Header.Get("Server")}
	if len(body) < 9 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/ipp") {
		return out
	}
	out["status"] = fmt.Sprintf("%d, 0x%04x", resp.StatusCode, binary.BigEndian.Uint16(body[2:4]))
	for name, value := range ippAttributes(body[8:]) {
		switch name {
		case "printer-make-and-model":
			out["make_and_model"] = value
		case "printer-uuid":
			out["uuid"] = strings.TrimPrefix(value, "urn:uuid:")
		case "printer-firmware-name":
			out["firmware_name"] = value
		case "printer-firmware-string-version":
			out["firmware_version"] = value
		case "printer-device-id":
			// IEEE 1284: "MFG:x;MDL:y;SN:z". The serial number is left out.
			for part := range strings.SplitSeq(value, ";") {
				key, v, _ := strings.Cut(part, ":")
				switch strings.ToUpper(strings.TrimSpace(key)) {
				case "MFG", "MANUFACTURER":
					out["id_maker"] = v
				case "MDL", "MODEL":
					out["id_model"] = v
				}
			}
		}
	}
	return out
}

// ippAttributes reads the first value of each attribute that is text or a
// name. It ends quietly where the bytes make no sense any more.
func ippAttributes(b []byte) map[string]string {
	out := map[string]string{}
	field := func() ([]byte, bool) {
		if len(b) < 2 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+n {
			return nil, false
		}
		v := b[2 : 2+n]
		b = b[2+n:]
		return v, true
	}
	for len(b) > 0 && len(out) < 100 {
		tag := b[0]
		b = b[1:]
		if tag == 3 {
			break
		}
		if tag < 0x10 { // a new group
			continue
		}
		name, ok := field()
		if !ok {
			break
		}
		value, ok := field()
		if !ok {
			break
		}
		switch tag {
		case 0x35, 0x36: // text or name with a language: length, language, length, text
			if len(value) < 2 {
				continue
			}
			n := int(binary.BigEndian.Uint16(value))
			if len(value) < 4+n {
				continue
			}
			value = value[4+n:]
		case 0x41, 0x42, 0x44, 0x45:
		default:
			continue
		}
		if _, twice := out[string(name)]; len(name) > 0 && !twice {
			out[string(name)] = string(value)
		}
	}
	return out
}
