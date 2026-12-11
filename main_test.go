// SPDX-FileCopyrightText: 2021 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}

func TestConfigureViperRegistersFlagsAndLoadsSelectedConfig(t *testing.T) {
	tempDir := t.TempDir()
	t.Chdir(tempDir)
	require.NoError(t, os.WriteFile("custom.yaml", []byte("primary:\n  address: :9000\n"), 0o600))

	flags := pflag.NewFlagSet(applicationName, pflag.ContinueOnError)
	config := viper.New()
	err := configureViper(applicationName, []string{
		"--file", "custom",
		"--cpuprofile", "cpu.out",
		"--memprofile", "mem.out",
	}, flags, config)
	require.NoError(t, err)
	require.NoError(t, config.ReadInConfig())

	require.Equal(t, filepath.Join(tempDir, "custom.yaml"), config.ConfigFileUsed())
	require.Equal(t, ":9000", config.GetString("primary.address"))
	require.Equal(t, ":8081", config.GetString("health.address"))
	require.Equal(t, "cpu.out", flags.Lookup("cpuprofile").Value.String())
	require.Equal(t, "mem.out", flags.Lookup("memprofile").Value.String())
}

// func TestPrintVersionInfo(t *testing.T) {
// 	testCases := []struct {
// 		name           string
// 		expectedOutput []string
// 		overrideValues func()
// 		lineCount      int
// 	}{
// 		{
// 			"default",
// 			[]string{
// 				"caduceus:",
// 				"version: \tundefined",
// 				"go version: \tgo",
// 				"built time: \tundefined",
// 				"git commit: \tundefined",
// 				"os/arch: \t",
// 			},
// 			func() {},
// 			6,
// 		},
// 		{
// 			"set values",
// 			[]string{
// 				"caduceus:",
// 				"version: \t1.0.0\n",
// 				"go version: \tgo",
// 				"built time: \tsome time\n",
// 				"git commit: \tgit sha\n",
// 				"os/arch: \t",
// 			},
// 			func() {
// 				Version = "1.0.0"
// 				BuildTime = "some time"
// 				GitCommit = "git sha"
// 			},
// 			6,
// 		},
// 	}
// 	for _, tc := range testCases {
// 		t.Run(tc.name, func(t *testing.T) {
// 			resetGlobals()
// 			tc.overrideValues()
// 			buf := &bytes.Buffer{}
// 			printVersionInfo(buf)
// 			count := 0
// 			for {
// 				line, err := buf.ReadString(byte('\n'))
// 				if err != nil {
// 					break
// 				}
// 				assert.Contains(t, line, tc.expectedOutput[count])
// 				if strings.Contains(line, "\t") {
// 					keyAndValue := strings.Split(line, "\t")
// 					// The value after the tab should have more than 2 characters
// 					// 1) the first character of the value and the new line
// 					assert.True(t, len(keyAndValue[1]) > 2)
// 				}
// 				count++
// 			}
// 			assert.Equal(t, tc.lineCount, count)
// 			resetGlobals()
// 		})
// 	}
// }

// func resetGlobals() {
// 	Version = "undefined"
// 	BuildTime = "undefined"
// 	GitCommit = "undefined"
// }
