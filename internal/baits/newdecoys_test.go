package baits

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"
)

func TestBitcoinWalletLooksLikeOne(t *testing.T) {
	g := NewGen()
	b := genBitcoinWallet(g)
	if len(b) < 8192 || !bytes.Equal(b[12:16], []byte{0x62, 0x31, 0x05, 0x00}) {
		t.Fatalf("wallet.dat: %d bytes, magic % x", len(b), b[12:16])
	}
	for _, w := range []string{"defaultkey", "minversion", "bestblock", "\x03key", "bc1q"} {
		if !bytes.Contains(b, []byte(w)) {
			t.Errorf("wallet.dat lacks %q", w)
		}
	}
	if bytes.Equal(b, genBitcoinWallet(g)) {
		t.Error("two wallets came out the same: the keys aren't random")
	}
}

func TestEthKeystoreIsV3(t *testing.T) {
	var ks struct {
		Address string `json:"address"`
		Version int    `json:"version"`
		Crypto  struct {
			Cipher, Ciphertext, KDF, MAC string
			KDFParams                    map[string]any `json:"kdfparams"`
		} `json:"crypto"`
	}
	if err := json.Unmarshal(genEthKeystore("7d2f0b8c4e1a9365c0de51f7a3b84e6c92d01f5a"), &ks); err != nil {
		t.Fatal(err)
	}
	if ks.Version != 3 || ks.Address != "7d2f0b8c4e1a9365c0de51f7a3b84e6c92d01f5a" || ks.Crypto.Cipher != "aes-128-ctr" || len(ks.Crypto.Ciphertext) != 64 || ks.Crypto.KDF != "scrypt" || len(ks.Crypto.MAC) != 64 {
		t.Fatalf("keystore: %+v", ks)
	}
}

func TestPidginAccountsParse(t *testing.T) {
	g := NewGen()
	b := genPidginAccounts(g)
	var doc struct {
		Accounts []struct {
			Protocol string `xml:"protocol"`
			Name     string `xml:"name"`
			Password string `xml:"password"`
		} `xml:"account"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Accounts) != 2 || doc.Accounts[0].Password == "" || !strings.HasPrefix(doc.Accounts[0].Name, g.User) {
		t.Fatalf("accounts.xml: %+v", doc)
	}
}

// Every generated accounts.xml parses, and keeps its password exactly,
// whatever characters the fake password has (& in 1 of ~9 files before).
func TestPidginAccountsAlwaysValidXML(t *testing.T) {
	for i := 0; i < 500; i++ {
		b := genPidginAccounts(NewGen())
		var doc struct {
			Accounts []struct {
				Password string `xml:"password"`
			} `xml:"account"`
		}
		if err := xml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		if len(doc.Accounts) != 2 || doc.Accounts[0].Password == "" {
			t.Fatalf("%s", b)
		}
	}
}
