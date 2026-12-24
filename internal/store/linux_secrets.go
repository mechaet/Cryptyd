package store

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

const encPrefix = "enc:"

func cloneCert(c *Certificate) (*Certificate, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var cp Certificate
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil, err
	}
	return &cp, nil
}

func protectCertSecrets(c *Certificate) (*Certificate, error) {
	cp, err := cloneCert(c)
	if err != nil {
		return nil, err
	}
	for i := range cp.PostProcessing.LinuxSSH.Targets {
		t := &cp.PostProcessing.LinuxSSH.Targets[i]
		if err := protectField(&t.PrivateKeyInline); err != nil {
			return nil, err
		}
		if err := protectField(&t.Passphrase); err != nil {
			return nil, err
		}
	}
	return cp, nil
}

func unprotectCertSecrets(c *Certificate) {
	for i := range c.PostProcessing.LinuxSSH.Targets {
		t := &c.PostProcessing.LinuxSSH.Targets[i]
		unprotectField(&t.PrivateKeyInline)
		unprotectField(&t.Passphrase)
	}
}

func protectField(v *string) error {
	if v == nil || *v == "" || strings.HasPrefix(*v, encPrefix) {
		return nil
	}
	enc, err := Protect([]byte(*v))
	if err != nil {
		return err
	}
	*v = encPrefix + base64.StdEncoding.EncodeToString(enc)
	return nil
}

func unprotectField(v *string) {
	if v == nil || !strings.HasPrefix(*v, encPrefix) {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(*v, encPrefix))
	if err != nil {
		return
	}
	plain, err := Unprotect(raw)
	if err != nil {
		return
	}
	*v = string(plain)
}
