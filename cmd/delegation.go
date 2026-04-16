package cmd

import "github.com/spf13/cobra"

var delegationCmd = &cobra.Command{
	Use:   "delegation",
	Short: "Manage zone delegation",
}

func init() {
	rootCmd.AddCommand(delegationCmd)
}
