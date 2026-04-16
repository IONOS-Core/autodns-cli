package cmd

import "github.com/spf13/cobra"

var dsCmd = &cobra.Command{
	Use:   "ds",
	Short: "Manage DNSSEC delegation signers",
}

func init() {
	rootCmd.AddCommand(dsCmd)
}
