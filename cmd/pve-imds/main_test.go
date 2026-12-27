package main

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitConfig_NestedEnvironmentVariables(t *testing.T) {
	t.Cleanup(viper.Reset)
	t.Setenv("PVE_IMDS_JWTSVID_PRIVATE_KEY_PATH", "/tmp/key")
	require.NoError(t, initConfig(""))
	assert.Equal(t, "/tmp/key", viper.GetString("jwtsvid.private_key_path"))
}
