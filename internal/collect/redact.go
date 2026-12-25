package collect

import (
	"regexp"
	"strings"
)

// Redacted replaces a value that is likely to be a secret. The key or the
// directive stays in the fact, so a detection can still see that a value is
// set. It cannot see what the value is.
const Redacted = "<redacted>"

// secretKeySuffixes are endings of lower-cased kv keys whose value is
// replaced by Redacted. The match is on the end of the key so that settings
// about passwords ("permitemptypasswords", "passwordauthentication") keep
// their value.
var secretKeySuffixes = []string{
	"password", "passwd", "passphrase", "secret", "token", "credentials",
	"apikey", "api_key", "api-key", "privatekey", "private_key", "private-key",
	"presharedkey", "preshared_key", "bindpw", "rootpw", "requirepass", "masterauth",
}

// secretKey reports whether a kv key names a secret.
func secretKey(key string) bool {
	for _, s := range secretKeySuffixes {
		if strings.HasSuffix(key, s) {
			return true
		}
	}
	return false
}

// urlPasswordRE matches the password of a URL with user information.
var urlPasswordRE = regexp.MustCompile(`(://[^/:@\s]+):[^/@\s]+@`)

// redactURLPassword removes the password from "scheme://user:password@host".
func redactURLPassword(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return urlPasswordRE.ReplaceAllString(s, "${1}:"+Redacted+"@")
}

// nginxHeaderDirectives set a request or response header, or a parameter
// passed to a backend, from "name value".
var nginxHeaderDirectives = map[string]bool{
	"proxy_set_header": true, "grpc_set_header": true, "add_header": true, "add_trailer": true,
	"fastcgi_param": true, "uwsgi_param": true, "scgi_param": true, "more_set_headers": true,
	"more_set_input_headers": true, "set": true,
}

// nginxSecretDirectives carry a secret as their whole argument list.
var nginxSecretDirectives = map[string]bool{
	"secure_link_secret": true, "secure_link_md5": true, "auth_jwt_key": true,
	"ssl_session_ticket_key_value": true,
}

// secretWords mark a header, parameter or variable name as carrying a
// credential.
var secretWords = []string{
	"authorization", "cookie", "token", "secret", "password", "passwd", "passphrase",
	"apikey", "api-key", "api_key", "credential", "x-auth", "private",
}

func namesSecret(name string) bool {
	name = strings.ToLower(name)
	for _, w := range secretWords {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// redactNginxArgs returns the arguments of a directive with likely secrets
// replaced. The directive name and, for header-like directives, the header
// name are kept.
func redactNginxArgs(name string, args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = redactURLPassword(a)
	}
	switch {
	case nginxSecretDirectives[name]:
		for i := range out {
			out[i] = Redacted
		}
	case nginxHeaderDirectives[name] && len(out) >= 2 && namesSecret(out[0]):
		for i := 1; i < len(out); i++ {
			out[i] = Redacted
		}
	}
	return out
}
