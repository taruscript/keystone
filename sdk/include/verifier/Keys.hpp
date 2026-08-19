//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#pragma once

#include <string>

typedef unsigned char byte;

/* Phase 10: bumped from 1024 to 8192 so the verifier-side struct
 * report_t can carry struct monitor_report v2 with K=8 frames
 * (~6 KiB).  Must stay in sync with the SM-side define in
 * sm/src/enclave.h. */
#define ATTEST_DATA_MAXLEN 8192
#define MDSIZE 64
#define SIGNATURE_SIZE 64
#define PUBLIC_KEY_SIZE 32

class PublicKey {
 public:
  byte data[PUBLIC_KEY_SIZE];
  explicit PublicKey(std::string hexstr);
};

class DevicePublicKey : public PublicKey {
 public:
  explicit DevicePublicKey(std::string hexstr) : PublicKey(hexstr) {}
};

class SecurityMonitorPublicKey : public PublicKey {
 public:
  explicit SecurityMonitorPublicKey(std::string hexstr) : PublicKey(hexstr) {}
};
