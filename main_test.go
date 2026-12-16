// SPDX-FileCopyrightText: 2021 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"runtime/pprof"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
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

func TestVersionFlagDoesNotRequireConfigFile(t *testing.T) {
	for _, argument := range []string{"--version", "-v"} {
		t.Run(argument, func(t *testing.T) {
			t.Chdir(t.TempDir())
			require.Equal(t, 0, caduceus([]string{argument}))
		})
	}
}

func TestStartCPUProfileOnlyWhenFlagIsSpecified(t *testing.T) {
	t.Run("omitted", func(t *testing.T) {
		profilePath := filepath.Join(t.TempDir(), "cpu.out")
		flags := pflag.NewFlagSet(applicationName, pflag.ContinueOnError)
		flags.String("cpuprofile", profilePath, "")

		stopCPUProfile := startCPUProfile(flags, zap.NewNop())
		require.Nil(t, stopCPUProfile)

		require.NoFileExists(t, profilePath)
	})

	t.Run("specified", func(t *testing.T) {
		profilePath := filepath.Join(t.TempDir(), "cpu.out")
		flags := pflag.NewFlagSet(applicationName, pflag.ContinueOnError)
		flags.String("cpuprofile", "cpuprofile", "")
		require.NoError(t, flags.Parse([]string{"--cpuprofile", profilePath}))

		stopCPUProfile := startCPUProfile(flags, zap.NewNop())
		require.NotNil(t, stopCPUProfile)
		stopCPUProfile()

		require.FileExists(t, profilePath)
	})
}

func TestCPUProfileRemainsActiveUntilCleanup(t *testing.T) {
	profilePath := filepath.Join(t.TempDir(), "cpu.out")
	flags := pflag.NewFlagSet(applicationName, pflag.ContinueOnError)
	flags.String("cpuprofile", "cpuprofile", "")
	require.NoError(t, flags.Parse([]string{"--cpuprofile", profilePath}))

	stopCPUProfile := startCPUProfile(flags, zap.NewNop())
	require.NotNil(t, stopCPUProfile)
	defer stopCPUProfile()

	secondProfile, err := os.Create(filepath.Join(t.TempDir(), "second.out"))
	require.NoError(t, err)
	err = pprof.StartCPUProfile(secondProfile)
	if err == nil {
		pprof.StopCPUProfile()
	}
	require.Error(t, err, "CPU profiling should remain active until cleanup")
	require.NoError(t, secondProfile.Close())
}

func TestWriteMemProfileOnlyWhenFlagIsSpecified(t *testing.T) {
	t.Run("omitted", func(t *testing.T) {
		profilePath := filepath.Join(t.TempDir(), "mem.out")
		flags := pflag.NewFlagSet(applicationName, pflag.ContinueOnError)
		flags.String("memprofile", profilePath, "")

		writeMemProfile(flags, zap.NewNop())

		require.NoFileExists(t, profilePath)
	})

	t.Run("specified", func(t *testing.T) {
		profilePath := filepath.Join(t.TempDir(), "mem.out")
		flags := pflag.NewFlagSet(applicationName, pflag.ContinueOnError)
		flags.String("memprofile", "memprofile", "")
		require.NoError(t, flags.Parse([]string{"--memprofile", profilePath}))

		writeMemProfile(flags, zap.NewNop())

		info, err := os.Stat(profilePath)
		require.NoError(t, err)
		require.Positive(t, info.Size())
	})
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
