package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/samur005/qwdtt-router-client/internal/profiles"
	"github.com/samur005/qwdtt-router-client/internal/servers"
)

func (s *Server) loadExtraServers() []servers.Server {
	var list []servers.Server
	_ = s.store.Load("servers.json", &list)
	return list
}

func (s *Server) saveExtraServers(list []servers.Server) error {
	return s.store.Save("servers.json", list, true)
}

func (s *Server) allServers(profileID string) []servers.Server {
	var out []servers.Server
	for _, p := range s.loadProfiles() {
		if profileID != "" && p.ID != profileID {
			continue
		}
		sv := servers.FromProfile(p)
		out = append(out, sv)
	}
	for _, sv := range s.loadExtraServers() {
		if profileID != "" && sv.ProfileID != profileID {
			continue
		}
		replaced := false
		for i, ex := range out {
			if ex.ID == sv.ID || (ex.ProfileID == sv.ProfileID && ex.Host == sv.Host && ex.DTLSPort == sv.DTLSPort) {
				out[i] = sv
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, sv)
		}
	}
	return out
}

func (s *Server) handleServersList(w http.ResponseWriter, r *http.Request) {
	list := s.allServers(r.URL.Query().Get("profileId"))
	pub := make([]map[string]any, 0, len(list))
	for _, sv := range list {
		pub = append(pub, sv.Public())
	}
	writeJSON(w, r, http.StatusOK, items(pub))
}

func (s *Server) findServer(id string) (servers.Server, bool) {
	for _, sv := range s.allServers("") {
		if sv.ID == id {
			return sv, true
		}
	}
	return servers.Server{}, false
}

func (s *Server) handleServerProbe(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.findServer(r.PathValue("id"))
	if !ok {
		writeError(w, r, "not_found", "server not found", nil)
		return
	}
	res := servers.Probe(r.Context(), sv.Host, servers.PortsOf(sv), 2*time.Second, nil, nil)
	servers.ApplyProbe(&sv, res)
	s.upsertExtra(sv)
	writeJSON(w, r, http.StatusOK, sv.Public())
}

func (s *Server) upsertExtra(sv servers.Server) {
	list := s.loadExtraServers()
	found := false
	for i, x := range list {
		if x.ID == sv.ID {
			list[i] = sv
			found = true
			break
		}
	}
	if !found {
		list = append(list, sv)
	}
	_ = s.saveExtraServers(list)
}

func (s *Server) handleServerActivate(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.findServer(r.PathValue("id"))
	if !ok {
		writeError(w, r, "not_found", "server not found", nil)
		return
	}
	st := s.mgr.Snapshot()
	if st.State == "CONNECTED" || st.State == "STARTING" || st.State == "RECONNECTING" || st.State == "DEGRADED" {
		if st.ProfileID == sv.ProfileID && st.ServerHost != sv.Host {
			writeError(w, r, "state_conflict", "disconnect or reconnect to switch the active server", nil)
			return
		}
	}
	list := s.loadProfiles()
	for i, p := range list {
		if p.ID == sv.ProfileID {
			list[i].Active = true
			list[i].Host = sv.Host
			list[i].DTLSPort = sv.DTLSPort
			if sv.WGPort != 0 {
				list[i].WGPort = sv.WGPort
			}
			if sv.Password != "" {
				list[i].Password = sv.Password
			}
			if len(sv.Hashes) > 0 {
				list[i].Hashes = sv.Hashes
			}
		} else {
			list[i].Active = false
		}
	}
	if err := s.saveProfiles(list); err != nil {
		writeError(w, r, "internal_error", err.Error(), nil)
		return
	}
	sv.Active = true
	s.upsertExtra(sv)
	writeJSON(w, r, http.StatusOK, sv.Public())
}

func (s *Server) handleProfileServerAdd(w http.ResponseWriter, r *http.Request) {
	pid := r.PathValue("id")
	var found *profiles.Profile
	for _, p := range s.loadProfiles() {
		if p.ID == pid {
			cp := p
			found = &cp
			break
		}
	}
	if found == nil {
		writeError(w, r, "not_found", "profile not found", nil)
		return
	}
	var req servers.Server
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, "validation_error", "invalid JSON", nil)
		return
	}
	req.ID = "srv-" + newID()
	req.ProfileID = pid
	if req.Name == "" {
		req.Name = req.Host
	}
	if req.Password == "" {
		req.Password = found.Password
	}
	if len(req.Hashes) == 0 {
		req.Hashes = found.Hashes
	}
	if req.DTLSPort == 0 {
		req.DTLSPort = found.DTLSPort
	}
	req.CreatedAt = time.Now().UTC()
	req.UpdatedAt = req.CreatedAt
	if err := req.Validate(); err != nil {
		writeError(w, r, "validation_error", err.Error(), nil)
		return
	}
	s.upsertExtra(req)
	writeJSON(w, r, http.StatusCreated, req.Public())
}

func (s *Server) handleServerPatch(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.findServer(r.PathValue("id"))
	if !ok {
		writeError(w, r, "not_found", "server not found", nil)
		return
	}
	var raw map[string]any
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeError(w, r, "validation_error", "invalid JSON", nil)
		return
	}
	if v, ok := raw["name"].(string); ok {
		sv.Name = v
	}
	if v, ok := raw["host"].(string); ok {
		sv.Host = v
	}
	if v, ok := asInt(raw["dtlsPort"]); ok {
		sv.DTLSPort = v
	}
	if v, ok := raw["password"].(string); ok && v != "" && v != profiles.Mask {
		sv.Password = v
	}
	sv.UpdatedAt = time.Now().UTC()
	s.upsertExtra(sv)
	writeJSON(w, r, http.StatusOK, sv.Public())
}

// handleServerDelete удаляет сервер всегда: из servers.json и, если сервер
// синтезирован из профиля, очищает привязку в профиле (Host/DTLSPort/WGPort).
// Активное подключение при этом не блокирует удаление: сервер просто исчезает
// из списка, а текущая сессия продолжает работать до переподключения.
func (s *Server) handleServerDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sv, ok := s.findServer(id)
	if !ok {
		writeError(w, r, "not_found", "server not found", nil)
		return
	}

	// 1. Убираем из extra servers.json
	var out []servers.Server
	for _, x := range s.loadExtraServers() {
		if x.ID == id {
			continue
		}
		out = append(out, x)
	}
	if out == nil {
		out = []servers.Server{}
	}
	if err := s.saveExtraServers(out); err != nil {
		writeError(w, r, "internal_error", err.Error(), nil)
		return
	}

	// 2. Если сервер синтезирован из профиля (или совпадает по profileId+host+port) —
	// очищаем привязку в профиле, чтобы он не возвращался в списке.
	profilesList := s.loadProfiles()
	changed := false
	for i, p := range profilesList {
		if p.ID != sv.ProfileID {
			continue
		}
		if p.Host == sv.Host && (p.DTLSPort == sv.DTLSPort || sv.DTLSPort == 0) {
			profilesList[i].Host = ""
			profilesList[i].DTLSPort = 0
			profilesList[i].WGPort = 0
			profilesList[i].Active = false
			changed = true
		}
	}
	if changed {
		if err := s.saveProfiles(profilesList); err != nil {
			writeError(w, r, "internal_error", err.Error(), nil)
			return
		}
	}

	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleServerHashes(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.findServer(r.PathValue("id"))
	if !ok {
		writeError(w, r, "not_found", "server not found", nil)
		return
	}
	var req struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Value) == "" {
		writeError(w, r, "validation_error", "value is required", nil)
		return
	}
	link := "qwdtt://config?peer=127.0.0.1:56000&pass=x&hashes=" + req.Value
	parsed, err := profiles.ParseLink(link)
	if err != nil || len(parsed.Hashes) == 0 {
		writeError(w, r, "validation_error", "cannot normalize hash", nil)
		return
	}
	hash := parsed.Hashes[0]
	for _, h := range sv.Hashes {
		if h == hash {
			writeJSON(w, r, http.StatusOK, sv.Public())
			return
		}
	}
	sv.Hashes = append(sv.Hashes, hash)
	sv.UpdatedAt = time.Now().UTC()
	s.upsertExtra(sv)
	list := s.loadProfiles()
	for i, p := range list {
		if p.ID == sv.ProfileID {
			list[i].Hashes = append(list[i].Hashes, hash)
		}
	}
	_ = s.saveProfiles(list)
	writeJSON(w, r, http.StatusOK, sv.Public())
}