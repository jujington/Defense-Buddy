package service

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/intel"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// intelLoop adds MalwareBazaar's recent fingerprints twice a day, once the
// person has set their abuse.ch key (`aba intel key`). abuse.ch asks for no
// more than one fetch every 5 minutes; this is far below that.
func (s *server) intelLoop(ctx context.Context) {
	wait := 10*time.Minute + rand.N(30*time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		s.safe("intel update", func() {
			sec, err := config.LoadSecrets()
			if err != nil || sec.AbuseKey == "" {
				return
			}
			cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			added, total, err := intel.UpdateRecent(cctx, paths.IntelDir(), sec.AbuseKey)
			if err != nil {
				s.log.Printf("intel update: %v", err)
				return
			}
			s.log.Printf("intel update: %d new fingerprints, %d in all", added, total)
		})
		wait = 12*time.Hour + rand.N(time.Hour)
	}
}
