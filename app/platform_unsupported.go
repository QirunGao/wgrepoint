//go:build !linux

package app

import "errors"

func systemDependencies() (Dependencies, error) {
	return Dependencies{}, errors.New("wgrepoint requires Linux")
}
