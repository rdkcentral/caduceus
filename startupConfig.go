// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"fmt"
	"os"
	"runtime/pprof"
	"strings"

	"github.com/rdkcentral/webpa-common/v2/server"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"go.uber.org/zap"
)

func configureViper(applicationName string, arguments []string, flags *pflag.FlagSet, config *viper.Viper) error {
	if flags != nil {
		flags.StringP("file", "f", applicationName, "base name of the configuration file")
		flags.StringP("cpuprofile", "c", "cpuprofile", "base name of the cpuprofile file")
		flags.StringP("memprofile", "m", "memprofile", "base name of the memprofile file")
		if err := flags.Parse(arguments); err != nil {
			return err
		}
	}

	config.AddConfigPath(fmt.Sprintf("/etc/%s", applicationName))
	config.AddConfigPath(fmt.Sprintf("$HOME/.%s", applicationName))
	config.AddConfigPath(".")
	config.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	config.SetEnvPrefix(applicationName)
	config.AutomaticEnv()

	config.SetDefault("primary.name", applicationName)
	config.SetDefault("primary.address", server.DefaultPrimaryAddress)
	config.SetDefault("primary.logConnectionState", server.DefaultLogConnectionState)
	config.SetDefault("alternate.name", fmt.Sprintf("%s.%s", applicationName, server.AlternateSuffix))
	config.SetDefault("health.name", fmt.Sprintf("%s.%s", applicationName, server.HealthSuffix))
	config.SetDefault("health.address", server.DefaultHealthAddress)
	config.SetDefault("health.logInterval", server.DefaultHealthLogInterval)
	config.SetDefault("health.logConnectionState", server.DefaultLogConnectionState)
	config.SetDefault("pprof.name", fmt.Sprintf("%s.%s", applicationName, server.PprofSuffix))
	config.SetDefault("pprof.address", server.DefaultPprofAddress)
	config.SetDefault("pprof.logConnectionState", server.DefaultLogConnectionState)
	config.SetDefault("metric.name", fmt.Sprintf("%s.%s", applicationName, server.MetricsSuffix))
	config.SetDefault("metric.address", server.DefaultMetricsAddress)
	config.SetDefault("project", server.DefaultProject)

	configName := applicationName
	if flags != nil {
		if fileFlag := flags.Lookup("file"); fileFlag != nil {
			configName = fileFlag.Value.String()
		}
		if err := config.BindPFlags(flags); err != nil {
			return err
		}
	}
	config.SetConfigName(configName)
	return nil
}

func startCPUProfile(flags *pflag.FlagSet, logger *zap.Logger) {
	if flags == nil {
		return
	}
	flag := flags.Lookup("cpuprofile")
	if flag == nil {
		return
	}

	file, err := os.Create(flag.Value.String())
	if err != nil {
		logger.Info("could not create CPU profile", zap.Error(err))
		return
	}
	defer file.Close()

	if err := pprof.StartCPUProfile(file); err != nil {
		logger.Info("could not start CPU profile", zap.Error(err))
		return
	}
	defer pprof.StopCPUProfile()
}
