// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "time"

func tick() <-chan time.Time { return time.After(time.Second) }
