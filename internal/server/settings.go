package server

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
)

// Server-wide settings are encrypted with the master key and bound to their name.

func (a *App) setting(key string) ([]byte, bool, error) {
	var enc []byte
	if err := a.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&enc); err == sql.ErrNoRows {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	pt, err := a.v.OpenMaster(enc, "setting|"+key)
	return pt, err == nil, err
}

func (a *App) setSetting(key string, v []byte) error {
	enc, err := a.v.SealMaster(v, "setting|"+key)
	if err != nil {
		return err
	}
	_, err = a.db.Exec(`INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, key, enc, now())
	return err
}

func (a *App) settingJSON(key string, out any) (bool, error) {
	b, ok, err := a.setting(key)
	if !ok || err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, out)
}

func (a *App) setSettingJSON(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return a.setSetting(key, b)
}

// serverKey returns a random 32-byte key kept in the settings, creating it the first time.
func (a *App) serverKey(name string) ([]byte, error) {
	k, ok, err := a.setting(name)
	if err != nil || ok {
		return k, err
	}
	k = make([]byte, 32)
	rand.Read(k)
	return k, a.setSetting(name, k)
}

// signupMode is "invite" or "open". The server administrator's choice in the web app wins over ENVX_SIGNUP.
func (a *App) signupMode() string {
	if b, ok, err := a.setting("signup"); ok && err == nil && (string(b) == "open" || string(b) == "invite") {
		return string(b)
	}
	return a.cfg.Signup
}

// serverAdmin guards the pages for whoever runs this server. It has to be a person in a browser: a stolen
// terminal token must not be able to take over the whole installation.
func (a *App) serverAdmin(p *Principal) error {
	if p.User == nil || !p.User.ServerAdmin {
		return errForbidden
	}
	return browserOnly(p)
}
