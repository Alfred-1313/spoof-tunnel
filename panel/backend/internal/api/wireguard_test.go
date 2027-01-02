package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ParsaKSH/spoof-tunnel/panel/internal/db"
	"github.com/ParsaKSH/spoof-tunnel/panel/internal/manager"
	"github.com/gin-gonic/gin"
)

func TestWireGuardPairAndPort(t *testing.T) {
	gin.SetMode(gin.TestMode)
	root := t.TempDir()
	oldWGDir, oldUnitDir := wireGuardDir, systemdUnitDir
	wireGuardDir = filepath.Join(root, "wireguard")
	systemdUnitDir = filepath.Join(root, "systemd")
	t.Cleanup(func() { wireGuardDir, systemdUnitDir = oldWGDir, oldUnitDir })
	if err := os.MkdirAll(systemdUnitDir, 0700); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	priv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	scripts := map[string]string{
		"wg":        "#!/bin/sh\ncase \"$1\" in genkey) echo '" + priv + "';; pubkey) cat >/dev/null; echo '" + pub + "';; esac\n",
		"wg-quick":  "#!/bin/sh\nexit 0\n",
		"systemctl": "#!/bin/sh\nif [ \"$1\" = is-active ]; then exit 1; fi\nexit 0\n",
		"ip":        "#!/bin/sh\necho '127.0.0.1 via 127.0.0.1 dev lo src 127.0.0.1'\n",
		"spoof":     "#!/bin/sh\nexec sleep 30\n",
	}
	for name, source := range scripts {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(source), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	newPanel := func(name string) (*Server, *db.TunnelInstance) {
		database, err := db.InitDB(filepath.Join(root, name+".db"))
		if err != nil {
			t.Fatal(err)
		}
		mode := "local"
		if name == "outside" {
			mode = "remote"
		}
		instance := &db.TunnelInstance{Name: name, Mode: mode, ListenAddr: "127.0.0.1:5000", RemoteAddr: "127.0.0.1", ForwardAddr: "127.0.0.1:51820"}
		if err := database.Create(instance).Error; err != nil {
			t.Fatal(err)
		}
		mgr := manager.NewManager(database, filepath.Join(binDir, "spoof"), filepath.Join(root, name))
		t.Cleanup(func() { _ = mgr.StopInstance(instance.ID) })
		return NewServer(database, mgr, "/abcdef"), instance
	}
	outside, remoteInstance := newPanel("outside")
	iran, localInstance := newPanel("iran")

	call := func(handler gin.HandlerFunc, payload any) *httptest.ResponseRecorder {
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		handler(ctx)
		return recorder
	}

	offerResult := call(outside.handleWireGuardOffer, map[string]any{"instance_id": remoteInstance.ID, "interface": "wg0"})
	if offerResult.Code != 200 {
		t.Fatalf("offer: %d %s", offerResult.Code, offerResult.Body.String())
	}
	var offer struct {
		ID   string `json:"offer_id"`
		Code string `json:"pairing_code"`
	}
	if err := json.Unmarshal(offerResult.Body.Bytes(), &offer); err != nil {
		t.Fatal(err)
	}
	if len(offer.Code) != 40 {
		t.Fatalf("bad pairing code: %q", offer.Code)
	}

	remoteHTTP := httptest.NewServer(outside.Router())
	defer remoteHTTP.Close()
	connectResult := call(iran.handleWireGuardConnect, map[string]any{
		"instance_id": localInstance.ID, "interface": "wg1", "address": "10.7.0.2/24",
		"remote_panel_url": remoteHTTP.URL + "/abcdef/", "offer_id": offer.ID, "pairing_code": offer.Code,
	})
	if connectResult.Code != 200 {
		t.Fatalf("connect: %d %s", connectResult.Code, connectResult.Body.String())
	}
	for _, iface := range []string{"wg0", "wg1"} {
		data, err := os.ReadFile(filepath.Join(wireGuardDir, iface+".conf"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), managedWGMarker) || !strings.Contains(string(data), "PrivateKey = ") {
			t.Fatalf("incomplete %s config", iface)
		}
		info, err := os.Stat(filepath.Join(wireGuardDir, iface+".conf"))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("unsafe permissions on %s config: %v", iface, err)
		}
	}
	var remote db.TunnelInstance
	if err := outside.db.First(&remote, remoteInstance.ID).Error; err != nil || remote.ForwardAddr != "127.0.0.1:51820" || !remote.Enabled {
		t.Fatalf("remote Spoof forward: %q, %v", remote.ForwardAddr, err)
	}
	var local db.TunnelInstance
	if err := iran.db.First(&local, localInstance.ID).Error; err != nil || !local.Enabled {
		t.Fatalf("local Spoof tunnel must restart with the panel: %v", err)
	}

	// An offer can be consumed only once; a stale link cannot reconfigure the remote host.
	secret := sha256.Sum256([]byte(offer.Code))
	replay := pairRequest{Nonce: "00000000000000000000000000000000", ClientPublicKey: pub, ClientAddress: "10.7.0.2/24"}
	replay.Proof = pairMAC(secret, offer.ID, replay.Nonce, replay.ClientPublicKey, replay.ClientAddress)
	replayBody, _ := json.Marshal(replay)
	response, err := http.Post(remoteHTTP.URL+"/abcdef/api/wireguard/pair/"+offer.ID, "application/json", bytes.NewReader(replayBody))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusGone {
		t.Fatalf("replayed offer returned %d", response.StatusCode)
	}

	var link db.WireGuardLink
	if err := iran.db.Where("interface = ?", "wg1").First(&link).Error; err != nil {
		t.Fatal(err)
	}
	addResult := call(iran.handleWireGuardAddPort, map[string]any{"link_id": link.ID, "public_port": 55936})
	if addResult.Code != http.StatusCreated {
		t.Fatalf("add port: %d %s", addResult.Code, addResult.Body.String())
	}
	var port db.WireGuardPort
	if err := json.Unmarshal(addResult.Body.Bytes(), &port); err != nil {
		t.Fatal(err)
	}
	if port.TargetPort != 55936 || port.PublicIP != "127.0.0.1" {
		t.Fatalf("incorrect port mapping: %+v", port)
	}
	unit, err := os.ReadFile(filepath.Join(systemdUnitDir, "spoof-wg-wg1-55936.service"))
	if err != nil || !strings.Contains(string(unit), "10.7.0.1:55936") {
		t.Fatalf("incorrect service target: %s, %v", unit, err)
	}
	ctx := context.Background()
	if err := removePortUnits(ctx, "wg1", 55936); err != nil {
		t.Fatal(err)
	}
}

func TestWireGuardValidation(t *testing.T) {
	if _, err := remotePairURL("http://127.0.0.1:8080/abcdef/", "127.0.0.2", strings.Repeat("a", 24)); err == nil {
		t.Fatal("accepted remote panel on a different IP")
	}
	if _, err := remotePairURL("http://127.0.0.1:8080/abcdef/", "127.0.0.1", strings.Repeat("a", 24)); err != nil {
		t.Fatal(err)
	}
	if _, err := remotePairURL("http://127.0.0.1:8080/abcdef/", "127.0.0.1", "../../etc/passwd"); err == nil {
		t.Fatal("accepted malformed offer ID")
	}
	if validMAC(pairMAC(sha256.Sum256([]byte("secret")), "offer"), "not-a-mac") {
		t.Fatal("accepted invalid proof")
	}
}
