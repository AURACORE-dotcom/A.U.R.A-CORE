// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_COMMON_LICENSE_INFO_H
#define BITCOIN_COMMON_LICENSE_INFO_H

#include <string>

//! Copyright lines. own_prefix is used for the AURA Core line and strPrefix for
//! the Bitcoin Core line it is based on (own_prefix defaults to strPrefix).
std::string CopyrightHolders(const std::string& strPrefix, const std::string& own_prefix = {});

//! Years of the AURA Core copyright, e.g. "2026" or "2026-2027".
std::string AuraCopyrightYears();

/** Returns licensing information (for -version) */
std::string LicenseInfo();

#endif // BITCOIN_COMMON_LICENSE_INFO_H
