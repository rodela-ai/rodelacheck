package all

import (
	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/checks/deps"
	"github.com/rodela-ai/rodelacheck/internal/checks/linuxsupply"
	"github.com/rodela-ai/rodelacheck/internal/checks/pki"
	"github.com/rodela-ai/rodelacheck/internal/checks/ssh"
	"github.com/rodela-ai/rodelacheck/internal/checks/transport"
)

func Register(r *check.Registry) error {
	families := [][]check.Check{
		transport.Checks(),
		ssh.Checks(),
		pki.Checks(),
		deps.Checks(),
		linuxsupply.Checks(),
	}
	for _, family := range families {
		for _, c := range family {
			if err := r.Register(c); err != nil {
				return err
			}
		}
	}
	return nil
}

func NewRegistry() (*check.Registry, error) {
	r := check.NewRegistry()
	if err := Register(r); err != nil {
		return nil, err
	}
	return r, nil
}

func Checks() []check.Check {
	r, err := NewRegistry()
	if err != nil {
		panic(err)
	}
	return r.All()
}
