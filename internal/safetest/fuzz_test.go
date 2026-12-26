package safetest

import (
	"bytes"
	"net"
	"testing"
	"time"

	"provaset/internal/model"
)

// deaf is a connection that takes everything and answers with fixed bytes.
type deaf struct {
	net.Conn
	r *bytes.Reader
}

func (d deaf) Read(p []byte) (int, error)  { return d.r.Read(p) }
func (d deaf) Write(p []byte) (int, error) { return len(p), nil }
func (d deaf) SetDeadline(time.Time) error { return nil }

// Whatever a service says, reading it ends, does not panic and gives clean text.
func FuzzAnswers(f *testing.F) {
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x00\x0c\x04"))
	f.Add(openWireGreeting(map[string]string{"ProviderVersion": "5.18.2"}, []byte{1, 2, 3}))
	f.Add(opMsg(1, document(word("version", "8.0.1"), texts("compression", "zlib"), yes("ok"))))
	f.Add([]byte("220 mx ESMTP Exim 4.89\r\n"))
	f.Add([]byte{22, 3, 1, 0, 4, 2, 0, 0, 0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		for name, read := range map[string]func(*wire) (Answer, error){
			"ssh": askSSH, "smtp": askSMTP, "openwire": askOpenWire, "hello": askMongoHello, "version": askMongoVersion,
			"tls": func(w *wire) (Answer, error) {
				return askTLS(w, model.SafeOffer{Version: "tls1.2", Ciphers: "usual"}, "x")
			},
		} {
			w, err := newWire(deaf{r: bytes.NewReader(raw)}, time.Now().Add(Patience))
			if err != nil {
				t.Fatal(err)
			}
			answer, _ := read(w)
			for field, v := range answer {
				if len(v.List) > 2*maxListed {
					t.Errorf("%s: %s has %d names", name, field, len(v.List))
				}
				for _, text := range append(v.List, v.Text) {
					if clean(text, 300) != text {
						t.Errorf("%s: %s holds %q", name, field, text)
					}
				}
			}
		}
	})
}
