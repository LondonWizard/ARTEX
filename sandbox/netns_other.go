//go:build !linux

package sandbox

import (
	"context"
	"fmt"
)

type netnsState struct {
	name       string
	relayURL   string
	resolvFile string
	caFile     string
	caHostFile string
}

func (c *Controller) ensureNetnsLocked(context.Context) error {
	if c.netnsRequested {
		return fmt.Errorf("%w: per-session netns broker is supported only on Linux", ErrContainmentUnproven)
	}
	return nil
}

func (c *Controller) closeNetnsLocked() error { return nil }

func verifyRawAttestation() error {
	return fmt.Errorf("raw netns admission is supported only on Linux")
}
