package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ParsaKSH/spoof-tunnel/panel/internal/db"
	"github.com/gin-gonic/gin"
)

type pairOffer struct {
	InstanceID    uint
	Interface     string
	ServerAddress string
	ClientIP      string
	ListenPort    int
	Secret        [32]byte
	Expires       time.Time
}

type pairRequest struct {
	Nonce           string `json:"nonce"`
	ClientPublicKey string `json:"client_public_key"`
	ClientAddress   string `json:"client_address"`
	Proof           string `json:"proof"`
}

type pairResponse struct {
	ServerPublicKey string `json:"server_public_key"`
	ServerAddress   string `json:"server_address"`
	ListenPort      int    `json:"listen_port"`
	Proof           string `json:"proof"`
}

func pairMAC(secret [32]byte, parts ...string) string {
	mac := hmac.New(sha256.New, secret[:])
	for _, part := range parts {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func validMAC(expected, got string) bool {
	a, errA := hex.DecodeString(expected)
	b, errB := hex.DecodeString(got)
	return errA == nil && errB == nil && hmac.Equal(a, b)
}

func (s *Server) handleWireGuardLinks(c *gin.Context) {
	var links []db.WireGuardLink
	var ports []db.WireGuardPort
	if err := s.db.Order("id asc").Find(&links).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.db.Order("id asc").Find(&ports).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	type linkStatus struct {
		db.WireGuardLink
		Active       bool   `json:"active"`
		HandshakeAge *int64 `json:"handshake_age_seconds"`
		Received     uint64 `json:"received_bytes"`
		Sent         uint64 `json:"sent_bytes"`
	}
	result := make([]linkStatus, 0, len(links))
	for _, link := range links {
		active, age, received, sent := wireGuardRuntime(c.Request.Context(), link.Interface)
		result = append(result, linkStatus{link, active, age, received, sent})
	}
	c.JSON(http.StatusOK, gin.H{"installed": wireGuardAvailable(), "links": result, "ports": ports})
}

func (s *Server) handleWireGuardOffer(c *gin.Context) {
	if !wireGuardAvailable() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WireGuard is not installed; rerun the panel installer"})
		return
	}
	var req struct {
		InstanceID    uint   `json:"instance_id"`
		Interface     string `json:"interface"`
		ServerAddress string `json:"server_address"`
		ClientAddress string `json:"client_address"`
		ListenPort    int    `json:"listen_port"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Interface == "" {
		req.Interface = "wg0"
	}
	if req.ServerAddress == "" {
		req.ServerAddress = "10.7.0.1/24"
	}
	if req.ClientAddress == "" {
		req.ClientAddress = "10.7.0.2/24"
	}
	if req.ListenPort == 0 {
		req.ListenPort = 51820
	}
	if err := validateInterface(req.Interface); err != nil || !validPort(req.ListenPort) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid interface or WireGuard listen port"})
		return
	}
	serverAddress, serverIP, serverErr := validateCIDR(req.ServerAddress)
	_, clientIP, clientErr := validateCIDR(req.ClientAddress)
	_, network, _ := net.ParseCIDR(serverAddress)
	if serverErr != nil || clientErr != nil || !network.Contains(clientIP) || serverIP.Equal(clientIP) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "server and client addresses must be distinct IPv4 addresses in one subnet"})
		return
	}
	var instance db.TunnelInstance
	if s.db.First(&instance, req.InstanceID).Error != nil || instance.Mode != "remote" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "select a Remote Spoof tunnel"})
		return
	}
	var existing db.WireGuardLink
	if s.db.Where("interface = ? OR instance_id = ?", req.Interface, req.InstanceID).First(&existing).Error == nil && (existing.Interface != req.Interface || existing.InstanceID != req.InstanceID) {
		c.JSON(http.StatusConflict, gin.H{"error": "interface or Spoof tunnel is already linked elsewhere"})
		return
	}
	code, err := randomHex(20)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not generate pairing code"})
		return
	}
	id, err := randomHex(12)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not generate offer ID"})
		return
	}
	offer := pairOffer{InstanceID: req.InstanceID, Interface: req.Interface,
		ServerAddress: serverAddress, ClientIP: clientIP.String(), ListenPort: req.ListenPort,
		Secret: sha256.Sum256([]byte(code)), Expires: time.Now().Add(10 * time.Minute)}
	s.offerMu.Lock()
	for key, old := range s.offers {
		if time.Now().After(old.Expires) {
			delete(s.offers, key)
		}
	}
	s.offers[id] = offer
	s.offerMu.Unlock()
	c.JSON(http.StatusOK, gin.H{"offer_id": id, "pairing_code": code, "expires_at": offer.Expires})
}

func (s *Server) handleWireGuardPair(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	id := c.Param("id")
	var req pairRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pairing request"})
		return
	}
	if len(req.Nonce) != 32 || validatePublicKey(req.ClientPublicKey) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pairing data"})
		return
	}
	clientAddress, clientIP, err := validateCIDR(req.ClientAddress)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid client address"})
		return
	}
	s.offerMu.Lock()
	offer, exists := s.offers[id]
	if !exists || time.Now().After(offer.Expires) {
		s.offerMu.Unlock()
		c.JSON(http.StatusGone, gin.H{"error": "pairing offer expired; create a new code"})
		return
	}
	expected := pairMAC(offer.Secret, id, req.Nonce, req.ClientPublicKey, clientAddress)
	if !validMAC(expected, req.Proof) || !clientIP.Equal(net.ParseIP(offer.ClientIP)) {
		s.offerMu.Unlock()
		c.JSON(http.StatusUnauthorized, gin.H{"error": "pairing code or client address does not match"})
		return
	}
	delete(s.offers, id)
	s.offerMu.Unlock()
	var instance db.TunnelInstance
	if s.db.First(&instance, offer.InstanceID).Error != nil || instance.Mode != "remote" {
		c.JSON(http.StatusConflict, gin.H{"error": "remote Spoof tunnel is unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	private, public, err := newWireGuardKeys(ctx)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	config := serverWGConfig(offer.ServerAddress, offer.ListenPort, private, req.ClientPublicKey, offer.ClientIP)
	if err := writeManagedWGConfig(offer.Interface, config); err != nil {
		c.JSON(409, gin.H{"error": err.Error()})
		return
	}
	if err := enableWireGuard(ctx, offer.Interface); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	forward := net.JoinHostPort("127.0.0.1", strconv.Itoa(offer.ListenPort))
	if err := s.db.Model(&instance).Update("forward_addr", forward).Error; err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if status, _ := s.manager.InstanceStatus(instance.ID); status == "running" {
		if err := s.manager.RestartInstance(instance.ID); err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
	} else {
		if err := s.manager.StartInstance(instance.ID); err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
	}
	if err := s.db.Model(&instance).Update("enabled", true).Error; err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	link := db.WireGuardLink{InstanceID: instance.ID, Interface: offer.Interface, Role: "server", Address: offer.ServerAddress,
		PeerIP: offer.ClientIP, PublicKey: public, PeerPublicKey: req.ClientPublicKey, ListenPort: offer.ListenPort}
	var old db.WireGuardLink
	if s.db.Where("interface = ?", offer.Interface).First(&old).Error == nil {
		link.ID = old.ID
	}
	if err := s.db.Save(&link).Error; err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	response := pairResponse{ServerPublicKey: public, ServerAddress: offer.ServerAddress, ListenPort: offer.ListenPort}
	response.Proof = pairMAC(offer.Secret, id, req.Nonce, public, offer.ServerAddress, strconv.Itoa(offer.ListenPort))
	c.JSON(http.StatusOK, response)
}

func remotePairURL(raw, expectedHost, offerID string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("enter the full HTTP(S) URL of the remote panel")
	}
	if net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).Equal(net.ParseIP(expectedHost)) || u.Port() == "" {
		return "", errors.New("remote panel URL must use the Spoof tunnel's remote server IP and panel port")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 0 || len(parts[0]) < 6 || len(parts[0]) > 64 {
		return "", errors.New("remote panel URL is missing its web path")
	}
	for _, r := range parts[0] {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return "", errors.New("invalid remote panel web path")
		}
	}
	if len(offerID) != 24 {
		return "", errors.New("invalid offer ID")
	}
	if _, err := hex.DecodeString(offerID); err != nil {
		return "", errors.New("invalid offer ID")
	}
	u.Path = "/" + parts[0] + "/api/wireguard/pair/" + offerID
	u.RawPath = ""
	return u.String(), nil
}

func (s *Server) handleWireGuardConnect(c *gin.Context) {
	if !wireGuardAvailable() {
		c.JSON(503, gin.H{"error": "WireGuard is not installed; rerun the panel installer"})
		return
	}
	var req struct {
		InstanceID     uint   `json:"instance_id"`
		Interface      string `json:"interface"`
		Address        string `json:"address"`
		RemotePanelURL string `json:"remote_panel_url"`
		OfferID        string `json:"offer_id"`
		PairingCode    string `json:"pairing_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if req.Interface == "" {
		req.Interface = "wg0"
	}
	if req.Address == "" {
		req.Address = "10.7.0.2/24"
	}
	if err := validateInterface(req.Interface); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	address, clientIP, err := validateCIDR(req.Address)
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if len(req.PairingCode) != 40 {
		c.JSON(400, gin.H{"error": "invalid pairing code"})
		return
	}
	if _, err := hex.DecodeString(req.PairingCode); err != nil {
		c.JSON(400, gin.H{"error": "invalid pairing code"})
		return
	}
	var instance db.TunnelInstance
	if s.db.First(&instance, req.InstanceID).Error != nil || instance.Mode != "local" {
		c.JSON(400, gin.H{"error": "select a Local Spoof tunnel"})
		return
	}
	endpoint, err := localSpoofEndpoint(instance.ListenAddr)
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	pairURL, err := remotePairURL(req.RemotePanelURL, instance.RemoteAddr, req.OfferID)
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	var existing db.WireGuardLink
	if s.db.Where("interface = ? OR instance_id = ?", req.Interface, req.InstanceID).First(&existing).Error == nil && (existing.Interface != req.Interface || existing.InstanceID != req.InstanceID) {
		c.JSON(409, gin.H{"error": "interface or Spoof tunnel is already linked elsewhere"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	private, public, err := newWireGuardKeys(ctx)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	nonce, err := randomHex(16)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not generate nonce"})
		return
	}
	secret := sha256.Sum256([]byte(strings.ToLower(req.PairingCode)))
	request := pairRequest{Nonce: nonce, ClientPublicKey: public, ClientAddress: address}
	request.Proof = pairMAC(secret, req.OfferID, nonce, public, address)
	body, _ := json.Marshal(request)
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, pairURL, bytes.NewReader(body))
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	httpResponse, err := client.Do(httpRequest)
	if err != nil {
		c.JSON(502, gin.H{"error": "could not reach remote panel: " + err.Error()})
		return
	}
	defer httpResponse.Body.Close()
	limited, _ := io.ReadAll(io.LimitReader(httpResponse.Body, 8192))
	if httpResponse.StatusCode != http.StatusOK {
		var remoteError struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(limited, &remoteError)
		if remoteError.Error == "" {
			remoteError.Error = httpResponse.Status
		}
		c.JSON(502, gin.H{"error": "remote panel: " + remoteError.Error})
		return
	}
	var reply pairResponse
	if err := json.Unmarshal(limited, &reply); err != nil || validatePublicKey(reply.ServerPublicKey) != nil || !validPort(reply.ListenPort) {
		c.JSON(502, gin.H{"error": "invalid remote pairing response"})
		return
	}
	expected := pairMAC(secret, req.OfferID, nonce, reply.ServerPublicKey, reply.ServerAddress, strconv.Itoa(reply.ListenPort))
	if !validMAC(expected, reply.Proof) {
		c.JSON(502, gin.H{"error": "remote pairing response failed authentication"})
		return
	}
	_, serverIP, err := validateCIDR(reply.ServerAddress)
	_, clientNetwork, _ := net.ParseCIDR(address)
	if err != nil || !clientNetwork.Contains(serverIP) || serverIP.Equal(clientIP) {
		c.JSON(502, gin.H{"error": "remote WireGuard address is outside the client subnet"})
		return
	}
	config := clientWGConfig(address, private, reply.ServerPublicKey, serverIP.String(), endpoint)
	if status, _ := s.manager.InstanceStatus(instance.ID); status != "running" {
		if err := s.manager.StartInstance(instance.ID); err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
	}
	if err := writeManagedWGConfig(req.Interface, config); err != nil {
		c.JSON(409, gin.H{"error": err.Error()})
		return
	}
	if err := enableWireGuard(ctx, req.Interface); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if err := s.db.Model(&instance).Update("enabled", true).Error; err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	link := db.WireGuardLink{InstanceID: instance.ID, Interface: req.Interface, Role: "client", Address: address,
		PeerIP: serverIP.String(), PublicKey: public, PeerPublicKey: reply.ServerPublicKey, ListenPort: reply.ListenPort}
	if s.db.Where("interface = ?", req.Interface).First(&existing).Error == nil {
		link.ID = existing.ID
	}
	if err := s.db.Save(&link).Error; err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"link": link})
}

func (s *Server) handleWireGuardAddPort(c *gin.Context) {
	var req struct {
		LinkID     uint `json:"link_id"`
		PublicPort int  `json:"public_port"`
		TargetPort int  `json:"target_port"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if !validPort(req.PublicPort) {
		c.JSON(400, gin.H{"error": "invalid public TCP port"})
		return
	}
	if req.TargetPort == 0 {
		req.TargetPort = req.PublicPort
	}
	if !validPort(req.TargetPort) {
		c.JSON(400, gin.H{"error": "invalid target TCP port"})
		return
	}
	var link db.WireGuardLink
	if s.db.First(&link, req.LinkID).Error != nil || link.Role != "client" {
		c.JSON(400, gin.H{"error": "select a paired Local WireGuard interface"})
		return
	}
	var instance db.TunnelInstance
	if s.db.First(&instance, link.InstanceID).Error != nil {
		c.JSON(404, gin.H{"error": "Spoof tunnel not found"})
		return
	}
	publicIP, err := sourceIPv4For(c.Request.Context(), instance.RemoteAddr)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	var count int64
	s.db.Model(&db.WireGuardPort{}).Where("public_ip = ? AND public_port = ?", publicIP, req.PublicPort).Count(&count)
	if count > 0 {
		c.JSON(409, gin.H{"error": "this public TCP port is already assigned"})
		return
	}
	if err := createPortUnits(c.Request.Context(), link.Interface, publicIP, link.PeerIP, req.PublicPort, req.TargetPort); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	port := db.WireGuardPort{LinkID: link.ID, PublicIP: publicIP, PublicPort: req.PublicPort, TargetPort: req.TargetPort}
	if err := s.db.Create(&port).Error; err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, port)
}

func (s *Server) handleWireGuardRemovePort(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid port ID"})
		return
	}
	var port db.WireGuardPort
	if s.db.First(&port, id).Error != nil {
		c.JSON(404, gin.H{"error": "port not found"})
		return
	}
	var link db.WireGuardLink
	if s.db.First(&link, port.LinkID).Error != nil {
		c.JSON(404, gin.H{"error": "WireGuard interface not found"})
		return
	}
	if err := removePortUnits(c.Request.Context(), link.Interface, port.PublicPort); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if err := s.db.Delete(&port).Error; err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
