package engine

import "certpilot/internal/challenge/http01"

func newHTTP(bind string, port int) *http01.Presenter {
	return http01.New(bind, port)
}
