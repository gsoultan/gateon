#!/bin/sh
# Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
# SPDX-License-Identifier: MIT
#
# The cargo that a release is built with. The program it makes says which
# crates are in it, in which versions: a scanner of the file or of the image
# finds a vulnerable one, and the SBOM of a release is made from that.
unset CARGO
exec cargo auditable "$@"
