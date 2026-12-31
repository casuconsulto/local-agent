//go:build !windows

package main

// non-windows: the console surface is the prompt window.
func showVaultPromptWindow(m *vaultManifest, consequence string) (map[string]string, bool, error) {
	return consoleVaultPrompt(m, consequence)
}
