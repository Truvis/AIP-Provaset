package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"provaset/internal/device/sshtest"
)

// playShell plays the command line of the systems that are asked in no other way. The
// words are those of the pages that internal/device/shelltable.go names.
func playShell(m machine) (*played, error) {
	d := &sshtest.Device{User: "provaset"}
	way := m.System
	switch m.System {
	case "ise":
		release, patch, _ := strings.Cut(strings.NewReplacer(" Patch ", "|", " p", "|", "P", "|").Replace(m.Version), "|")
		release = strings.TrimSuffix(release, ".0")
		text := "Cisco Identity Services Engine\n---------------------------------------------\nVersion      : " + release + ".0.430\nBuild Date   : Tue Jul 4 00:31:18 2023\n\n"
		if patch != "" {
			text += "Cisco Identity Services Engine Patch\n---------------------------------------------\nVersion      : " + patch + "\nInstall Date : Tue Dec 17 09:57:23 2024\n\n"
		}
		d.Prompt, d.Answers = "ise1/admin# ", map[string]string{"show version": text}
	case "sdwan-manager", "sdwan-controller":
		d.Prompt, d.Answers = "controller# ", map[string]string{"show software": "VERSION    ACTIVE   DEFAULT PREVIOUS CONFIRMED TIMESTAMP\n-----------\n" + m.Version + "     true    true    false    auto     2023-05-02T16:48:45-00:00\n1.0.0      false   false   true     user     2023-05-02T19:16:09-00:00\n"}
	case "gaia":
		release, take, _ := strings.Cut(m.Version, " Take ")
		if take == "" {
			take = "0"
		}
		d.Prompt, d.Answers = "MyGW> ", map[string]string{
			"show version all":     "Product version Check Point Gaia " + release + "\nOS build 627\nOS kernel version 3.10.0\nOS edition 64-bit\n",
			"cpstat os -f updates": "\nInstalled Jumbo take: " + take + "\n",
		}
	default:
		return nil, nil
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if d.Key, err = ssh.NewPublicKey(public); err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return nil, err
	}
	at, err := d.Start("127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &played{
		target: fmt.Sprintf("ssh+%s://provaset@%s", way, at),
		access: []string{"host_key: " + d.Fingerprint(), "key_file: key-{n}"},
		files:  map[string]string{"key-{n}": strings.TrimSpace(string(pem.EncodeToMemory(block)))},
	}, nil
}
