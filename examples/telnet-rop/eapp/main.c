/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Scrofa Note — vulnerable CTF enclave service.
 *
 * I/O model:
 *   Banner + prompt text is buffered in g_out and flushed once via
 *   OCALL_WRITE before blocking on input.  OCALL_GET_INPUT reads all
 *   client data in one shot — that is the LAST CTR-clearing event.
 *   Everything from that point until attest_enclave() is recorded in CTR.
 *
 * Vulnerability:
 *   mode 'X' calls buf_gets(note), which copies from the input buffer into
 *   note[NOTE_SIZE] with no length check — equivalent to gets(3).
 *   Overflow → overwrite saved ra in note_main's frame → ROP chain.
 *
 * Win condition:
 *   ROP to attest_and_report().  The SM reads the CTR buffer, counts the
 *   excess RETURN entries, sets ROP_DETECTED_FLAG, and signs the report.
 *
 * Finding offsets (on the target):
 *   riscv64-linux-gnu-objdump -d telnet-eapp | grep -A 20 '<note_main>:'
 *   Look for:  addi sp,sp,-N   → frame size N
 *              sd   ra,M(sp)   → PADDING = M
 */
#include "app/eapp_utils.h"
#include "app/syscall.h"
#include "edge/edge_common.h"
#include "shared/rop_policy.h"

#define OCALL_WRITE        1
#define OCALL_GET_INPUT    2
#define OCALL_SEND_REPORT  3
#define OCALL_SPAWN_SHELL  5

#define NOTE_SIZE   0x100   /* 256 B — overflow target */
#define INPUT_MAX   4096

/* ── global I/O state ─────────────────────────────────────────────── */

static char   g_in[INPUT_MAX];
static size_t g_in_len, g_in_pos;

static char   g_out[2048];
static size_t g_out_pos;
/*
 * Keep the attestation report buffer out of the stack frame.
 * The eapp's normal path was exiting before reaching the first debug ocall in
 * attest_and_report(); using static storage avoids a multi-kilobyte frame here.
 */
static char   g_report_buf[KEYSTONE_REPORT_SIZE];

static const char g_save_id[] = "SCROFANOTESERVIC";

/* ── output helpers ───────────────────────────────────────────────── */

static void oputc(char c) {
  if (g_out_pos < sizeof(g_out) - 1) g_out[g_out_pos++] = c;
}
static void oputs(const char *s) { while (*s) oputc(*s++); }
static void oflush(void) {
  if (g_out_pos) {
    ocall(OCALL_WRITE, g_out, g_out_pos, NULL, 0);
    g_out_pos = 0;
  }
}

/* ── input helpers (NO ocalls after OCALL_GET_INPUT) ─────────────── */

/*
 * buf_gets — VULNERABILITY.
 * Reads a line from g_in into dst with NO length check.
 * Writing past NOTE_SIZE overwrites note_main's saved registers and ra.
 */
static void buf_gets(char *dst) {
  size_t i = 0;
  while (g_in_pos < g_in_len && g_in[g_in_pos] != '\n')
    dst[i++] = g_in[g_in_pos++];
  if (g_in_pos < g_in_len) g_in_pos++;
  dst[i] = '\0';
}

/* ── Win target ───────────────────────────────────────────────────── */

/*
 * attest_and_report — ROP chain must reach here.
 *
 * CTR has been accumulating since OCALL_GET_INPUT.  By the time the
 * exploit-triggered ROP chain calls attest_enclave(), the CTR holds a
 * stream of RETURN entries with very few matching CALL entries.
 * The SM's vendor policy detects the imbalance and signs the verdict.
 */
__attribute__((noinline, used))
void attest_and_report(void) {
  struct rop_attest_request req;
  req.magic    = ROP_ATTEST_MAGIC;
  req.reserved = 0;
  for (int i = 0; i < 32; i++) req.nonce[i] = (unsigned char)i;

  attest_enclave(g_report_buf, &req, sizeof(req));
  ocall(OCALL_SEND_REPORT, g_report_buf, sizeof(g_report_buf), NULL, 0);
  EAPP_RETURN(0);
}

/*
 * rop_spawn_shell — hidden ROP-only win target.
 *
 * No normal code path references this function. Reaching it requires
 * overwriting note_main's saved ra and landing here via the ROP chain.
 */
__attribute__((noinline, used))
void rop_spawn_shell(void) {
  ocall(OCALL_SPAWN_SHELL, NULL, 0, NULL, 0);
  EAPP_RETURN(0);
}

/* ── Note service ─────────────────────────────────────────────────── */

/*
 * note_main — the exploitable one-shot handler.
 *
 * Stack frame layout (verified via objdump of current binary):
 *   sp+0   .. sp+255  : note[256]  ← overflow starts here
 *   sp+256 .. sp+263  : saved s0
 *   sp+264 .. sp+271  : saved ra   ← overwrite this to hijack control
 *   (frame size = 272)
 *
 * Exploit offset: PADDING = 264  (auto-detected by exploit.py)
 */
void note_main(void) {
  char note[NOTE_SIZE];
  unsigned char mode = 'N';

  for (int i = 0; i < NOTE_SIZE; i++) note[i] = 0;

  if (g_in_len > 0) {
    mode = (unsigned char)g_in[0];
    g_in_pos = 1;
  }

  if (g_in_pos < g_in_len && g_in[g_in_pos] == '\r')
    g_in_pos++;
  if (g_in_pos < g_in_len && g_in[g_in_pos] == '\n')
    g_in_pos++;

  if (mode == 'X')
    buf_gets(note);   /* *** BUFFER OVERFLOW HERE *** */
  else
    attest_and_report();  /* normal path: avoid another enclave return */
}

/* ── Entry point ──────────────────────────────────────────────────── */

int main(void) {
  /* Send banner, flush once — this OCALL_WRITE clears CTR */
  oputs("(･(oo)･) Scrofa Note CTF\n");
  oputs("Savedata ID: ");
  oputs(g_save_id);
  oputs("\n");
  oflush();

  /* ── LAST CTR CLEAR ─────────────────────────────────────────── */
  {
    struct edge_data rd;
    ocall(OCALL_GET_INPUT, NULL, 0, &rd, sizeof(rd));
    g_in_len = rd.size < INPUT_MAX ? rd.size : INPUT_MAX;
    copy_from_shared(g_in, rd.offset, g_in_len);
    g_in_pos = 0;
  }
  /* ── CTR records everything from here ────────────────────────── */

  note_main();          /* overflow → ROP fires on return */
  attest_and_report();  /* normal (non-ROP) exit path */
}
