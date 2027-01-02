// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! An SDIO card behind the controller (SDIO Simplified Specification 3.00): the place of its
//! commands, CMD5, CMD52 and CMD53. None is built yet. What is built here sends through the
//! engine of the crate and has no way to the commands of a memory card, which are private to
//! `card`.
