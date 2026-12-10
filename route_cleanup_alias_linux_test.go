//go:build linux

package tun

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCleanupStaleIPTablesDefaultUsesOtherBackend(t *testing.T) {
	runCalicoIntegration(t, func() {
		legacy, err := exec.LookPath("iptables-legacy")
		require.NoError(t, err)
		legacyRestore, err := exec.LookPath("iptables-legacy-restore")
		require.NoError(t, err)
		nftBinary := os.Getenv("SING_TUN_NFT_XTABLES")
		if nftBinary == "" {
			nftBinary, err = exec.LookPath("iptables-nft")
			require.NoError(t, err, "a real nftables iptables frontend is required")
		}
		if libraryDir := os.Getenv("SING_TUN_NFT_LIBDIR"); libraryDir != "" {
			t.Setenv("LD_LIBRARY_PATH", libraryDir)
		}
		dir := t.TempDir()
		for name, target := range map[string]string{
			"iptables": nftBinary, "iptables-restore": nftBinary,
			"iptables-legacy": legacy, "iptables-legacy-restore": legacyRestore,
		} {
			require.NoError(t, os.Symlink(target, filepath.Join(dir, name)))
		}
		frontend := filepath.Join(dir, "iptables")
		require.NoError(t, runIPTables(frontend, "-t", "mangle", "-N", "STUN-DNAT-ALIAS"))
		require.NoError(t, runIPTables(frontend, "-t", "mangle", "-A", "PREROUTING", "-j", "STUN-DNAT-ALIAS"))
		require.NoError(t, runIPTables(frontend, "-t", "mangle", "-N", "UNRELATED-NFT"))
		originalPath := os.Getenv("PATH")
		t.Setenv("PATH", dir)
		b := &autoRouteDNATBypass{chainName: "STUN-DNAT-ALIAS", useNFTables: true}
		require.NoError(t, b.cleanupStaleIPTables())
		t.Setenv("PATH", originalPath)
		_, err = outputIPTables(frontend, "-t", "mangle", "-S", "STUN-DNAT-ALIAS")
		require.Error(t, err, "the default nftables frontend must be cleaned even when only the explicit legacy alias is installed")
		_, err = outputIPTables(frontend, "-t", "mangle", "-S", "UNRELATED-NFT")
		require.NoError(t, err, "cleanup must retain unrelated chains")
	})
}
