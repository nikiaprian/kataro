package server

import (
	"net/http"
	"strconv"
	"strings"

	"keitaro/internal/config"
	"keitaro/internal/gate"
)

func (h *handler) serveDashboard(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/login":
		h.login(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/logout":
		h.logout(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/":
		h.update(w, r)
	case r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "/login"):
		if sess, ok := h.currentSession(r); ok && r.URL.Path == "/" {
			h.writeDashboard(w, sess.csrf, "")
			return
		}
		if _, ok := h.currentSession(r); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		writeLogin(w, http.StatusOK, "")
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) login(w http.ResponseWriter, r *http.Request) {
	if err := readForm(w, r); err != nil {
		writeLogin(w, http.StatusBadRequest, "Permintaan tidak valid.")
		return
	}
	user := r.PostForm.Get("username")
	pass := r.PostForm.Get("password")
	if !sameText(user, adminUser) || !sameText(pass, adminPass) {
		writeLogin(w, http.StatusUnauthorized, "Nama atau kata sandi salah.")
		return
	}
	token, _, err := h.sessions.create()
	if err != nil {
		writeLogin(w, http.StatusInternalServerError, "Gagal membuat sesi.")
		return
	}
	setSessionCookie(w, token)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *handler) logout(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.currentSession(r)
	if !ok {
		writeLogin(w, http.StatusOK, "")
		return
	}
	if err := readForm(w, r); err != nil || !sameText(r.PostForm.Get("csrf"), sess.csrf) {
		http.Error(w, "sesi tidak valid", http.StatusForbidden)
		return
	}
	h.sessions.drop(sessionToken(r))
	clearSessionCookie(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *handler) update(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.currentSession(r)
	if !ok {
		writeLogin(w, http.StatusOK, "")
		return
	}
	if err := readForm(w, r); err != nil || !sameText(r.PostForm.Get("csrf"), sess.csrf) {
		http.Error(w, "sesi tidak valid", http.StatusForbidden)
		return
	}

	action := r.PostForm.Get("action")
	var err error
	switch action {
	case "add_domain":
		err = h.addDomain(r.PostForm.Get("host"), r.PostForm.Get("ssl") == "1", strings.TrimSpace(r.PostForm.Get("ssl_email")))
	case "delete_domain":
		err = h.deleteDomain(r.PostForm.Get("host"))
	case "add_route":
		err = h.addRoute(r.PostForm.Get("host"), r.PostForm.Get("target"), r.PostForm.Get("blocked_target"), r.PostForm.Get("slug"), r.PostForm.Get("params"))
	case "edit_route":
		err = h.editRoute(
			r.PostForm.Get("old_host"),
			r.PostForm.Get("old_slug"),
			r.PostForm.Get("old_params"),
			r.PostForm.Get("host"),
			r.PostForm.Get("target"),
			r.PostForm.Get("blocked_target"),
			r.PostForm.Get("slug"),
			r.PostForm.Get("params"),
		)
	case "delete_route":
		err = h.apply(func(cfg *config.Config) (*config.Config, error) {
			return config.RemoveRoute(cfg, r.PostForm.Get("host"), r.PostForm.Get("slug"), r.PostForm.Get("params"))
		})
		if err == nil {
			h.stats.forgetRoute(r.PostForm.Get("host"), r.PostForm.Get("slug"), r.PostForm.Get("params"))
		}
	case "add_country":
		err = h.apply(func(cfg *config.Config) (*config.Config, error) {
			return config.AddCountry(cfg, r.PostForm.Get("country"))
		})
	case "delete_country":
		err = h.apply(func(cfg *config.Config) (*config.Config, error) {
			return config.RemoveCountry(cfg, r.PostForm.Get("country"))
		})
	case "save_filters":
		max, convErr := atoiTrim(r.PostForm.Get("click_max"))
		if convErr != nil {
			err = errInvalid
			break
		}
		err = h.apply(func(cfg *config.Config) (*config.Config, error) {
			return config.SetFilters(
				cfg,
				r.PostForm.Get("click_limit") == "1",
				max,
				r.PostForm.Get("referer_only") == "1",
				r.PostForm.Get("block_meta_agents") == "1",
				r.PostForm.Get("block_other_agents") == "1",
			)
		})
	case "add_referer":
		err = h.apply(func(cfg *config.Config) (*config.Config, error) {
			return config.AddReferer(cfg, r.PostForm.Get("referer"))
		})
	case "delete_referer":
		err = h.apply(func(cfg *config.Config) (*config.Config, error) {
			return config.RemoveReferer(cfg, r.PostForm.Get("referer"))
		})
	case "reset_clicks":
		h.clicks.reset()
	default:
		h.writeDashboard(w, sess.csrf, "Perubahan tidak dikenali.")
		return
	}
	if err != nil {
		h.writeDashboard(w, sess.csrf, actionError(action, err))
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *handler) addDomain(host string, ssl bool, email string) error {
	normalized, err := config.NormalizeHost(host)
	if err != nil || isDashboardHost(normalized) {
		return errInvalid
	}
	if h.nginx != nil && h.nginx.Active() {
		if err := h.nginx.Install(normalized, ssl, email); err != nil {
			if saveErr := h.rememberDomain(host, email); saveErr != nil {
				return saveErr
			}
			return err
		}
	} else if ssl {
		if err := h.rememberDomain(host, email); err != nil {
			return err
		}
		return errString("domain tersimpan, tetapi SSL hanya tersedia saat aplikasi dijalankan di server dengan nginx")
	}
	return h.rememberDomain(host, email)
}

func (h *handler) rememberDomain(host, email string) error {
	return h.apply(func(cfg *config.Config) (*config.Config, error) {
		next, err := config.AddDomain(cfg, host)
		if err != nil {
			return nil, err
		}
		if email != "" {
			next.SSLEmail = email
		}
		return next, nil
	})
}

func (h *handler) deleteDomain(host string) error {
	normalized, err := config.NormalizeHost(host)
	if err != nil {
		return errInvalid
	}
	if h.nginx != nil && h.nginx.Active() {
		if err := h.nginx.Remove(normalized); err != nil {
			return err
		}
	}
	err = h.apply(func(cfg *config.Config) (*config.Config, error) {
		return config.RemoveDomain(cfg, host)
	})
	if err == nil {
		h.stats.forgetHost(normalized)
	}
	return err
}

func (h *handler) addRoute(host, target, blockedTarget, slug, params string) error {
	normalized, err := config.NormalizeHost(host)
	if err != nil || isDashboardHost(normalized) {
		return errInvalid
	}
	return h.apply(func(cfg *config.Config) (*config.Config, error) {
		return config.UpsertRoute(cfg, host, target, blockedTarget, slug, params)
	})
}

func (h *handler) editRoute(oldHost, oldSlug, oldParams, host, target, blockedTarget, slug, params string) error {
	normalized, err := config.NormalizeHost(host)
	if err != nil || isDashboardHost(normalized) {
		return errInvalid
	}
	err = h.apply(func(cfg *config.Config) (*config.Config, error) {
		return config.ReplaceRoute(cfg, oldHost, oldSlug, oldParams, host, target, blockedTarget, slug, params)
	})
	if err == nil {
		h.stats.rename(oldHost, oldSlug, oldParams, host, slug, params)
	}
	return err
}

func (h *handler) apply(fn func(*config.Config) (*config.Config, error)) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	next, err := fn(h.cfg)
	if err != nil {
		return err
	}
	if err := config.Save(h.path, next); err != nil {
		return errSave
	}
	h.cfg = next
	h.gate = gate.New(next)
	return nil
}

func actionError(action string, err error) string {
	if err == nil {
		return ""
	}
	if err == errSave {
		return "Gagal menyimpan konfigurasi."
	}
	if err != errInvalid {
		return err.Error()
	}
	switch action {
	case "add_country", "delete_country":
		return "Kode negara harus dua huruf, misalnya ID."
	case "add_domain", "delete_domain":
		return "Domain masuk tidak valid. Gunakan nama domain, bukan IP atau localhost."
	case "save_filters":
		return "Batas klik harus angka antara 1 dan 10000 per jam."
	case "add_referer", "delete_referer":
		return "Sumber iklan harus nama domain, misalnya facebook.com."
	default:
		return "Pilih domain masuk yang sudah ditambahkan, dan isi URL tujuan yang valid."
	}
}

func atoiTrim(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	return strconv.Atoi(raw)
}

func (h *handler) currentSession(r *http.Request) (session, bool) {
	return h.sessions.lookup(sessionToken(r))
}

func readForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	return r.ParseForm()
}

var (
	errInvalid = errString("invalid")
	errSave    = errString("save")
)

type errString string

func (e errString) Error() string { return string(e) }
