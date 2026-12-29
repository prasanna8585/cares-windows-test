/* TLS client on Schannel: probe MODE PORT. Prints the negotiated suite or the error. */
#define SCHANNEL_USE_BLACKLISTS
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <security.h>
#include <sspi.h>
#include <schannel.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static void us(UNICODE_STRING *u, WCHAR *s, size_t n) { u->Buffer = s; u->MaximumLength = (USHORT)n; u->Length = (USHORT)(n - sizeof(*s)); }
int main(int argc, char **argv)
{
  static WCHAR rsa[] = L"RSA", dh[] = L"DH", aes[] = L"AES", cbcm[] = L"ChainingModeCBC";
  static ALG_ID l1[] = { CALG_ECDH_EPHEM };
  static ALG_ID l2[] = { CALG_ECDH_EPHEM, CALG_AES_128, CALG_AES_256 };
  static ALG_ID l3[] = { CALG_ECDH_EPHEM, CALG_AES_128, CALG_AES_256, CALG_SHA_256, CALG_SHA_384 };
  static ALG_ID l4[] = { CALG_ECDH_EPHEM, CALG_AES_128, CALG_AES_256, CALG_SHA_256, CALG_SHA_384, CALG_RSA_SIGN, CALG_ECDSA };
  static ALG_ID l5[] = { CALG_ECDH_EPHEM, CALG_RSA_SIGN, CALG_ECDSA };
  static ALG_ID l6[] = { CALG_ECDH_EPHEM, CALG_SHA_256, CALG_SHA_384 };
  static char in[70000];
  const char *m = argv[1];
  DWORD flags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
  CredHandle c; CtxtHandle x; TimeStamp t; SECURITY_STATUS s; int have = 0; DWORD inlen = 0, attr;
  WSADATA w; SOCKET f; struct sockaddr_in a;
  if (argc < 3) return 2;
  if (m[0] == 'M') {
    SCH_CREDENTIALS cr; TLS_PARAMETERS p; CRYPTO_SETTINGS d[3]; UNICODE_STRING cbc;
    memset(&cr, 0, sizeof cr); memset(&p, 0, sizeof p); memset(d, 0, sizeof d);
    cr.dwVersion = SCH_CREDENTIALS_VERSION; cr.dwFlags = flags; cr.cTlsParameters = 1; cr.pTlsParameters = &p;
    p.grbitDisabledProtocols = SP_PROT_SSL2_CLIENT | SP_PROT_SSL3_CLIENT | SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT;
    if (m[1] == '1') {
      d[0].eAlgorithmUsage = TlsParametersCngAlgUsageKeyExchange; us(&d[0].strCngAlgId, rsa, sizeof rsa);
      d[1].eAlgorithmUsage = TlsParametersCngAlgUsageKeyExchange; us(&d[1].strCngAlgId, dh, sizeof dh);
      d[2].eAlgorithmUsage = TlsParametersCngAlgUsageCipher; us(&d[2].strCngAlgId, aes, sizeof aes);
      us(&cbc, cbcm, sizeof cbcm); d[2].cChainingModes = 1; d[2].rgstrChainingModes = &cbc;
      p.cDisabledCrypto = 3; p.pDisabledCrypto = d;
    }
    s = AcquireCredentialsHandleA(NULL, UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cr, NULL, NULL, &c, &t);
  } else {
    SCHANNEL_CRED cr; memset(&cr, 0, sizeof cr); cr.dwVersion = SCHANNEL_CRED_VERSION; cr.dwFlags = flags; cr.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
#define L(n) case '0' + n: cr.palgSupportedAlgs = l##n; cr.cSupportedAlgs = sizeof l##n / sizeof *l##n; break
    switch (m[1]) { L(1); L(2); L(3); L(4); L(5); L(6); default: break; }
    s = AcquireCredentialsHandleA(NULL, UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cr, NULL, NULL, &c, &t);
  }
  if (s != SEC_E_OK) { printf("no credentials 0x%08lx\n", (unsigned long)s); return 1; }
  WSAStartup(0x202, &w); f = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((u_short)atoi(argv[2])); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  { DWORD to = 8000; setsockopt(f, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to); }
  if (connect(f, (struct sockaddr *)&a, sizeof a)) { printf("connect failed\n"); return 2; }
  for (;;) {
    SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL }, ib[2]; SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob }, id = { SECBUFFER_VERSION, 2, ib };
    ib[0].cbBuffer = inlen; ib[0].BufferType = SECBUFFER_TOKEN; ib[0].pvBuffer = in; ib[1].cbBuffer = 0; ib[1].BufferType = SECBUFFER_EMPTY; ib[1].pvBuffer = NULL;
    s = InitializeSecurityContextA(&c, have ? &x : NULL, "dot.test", ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_EXTENDED_ERROR | ISC_REQ_MANUAL_CRED_VALIDATION, 0, 0, have ? &id : NULL, 0, have ? NULL : &x, &od, &attr, &t);
    if (ob.pvBuffer && ob.cbBuffer) { send(f, ob.pvBuffer, (int)ob.cbBuffer, 0); FreeContextBuffer(ob.pvBuffer); }
    if (s != SEC_E_OK && s != SEC_I_CONTINUE_NEEDED && s != SEC_E_INCOMPLETE_MESSAGE) { printf("refused 0x%08lx\n", (unsigned long)s); return 1; }
    if (have && s != SEC_E_INCOMPLETE_MESSAGE) { if (ib[1].BufferType == SECBUFFER_EXTRA) { memmove(in, in + inlen - ib[1].cbBuffer, ib[1].cbBuffer); inlen = ib[1].cbBuffer; } else inlen = 0; }
    have = 1;
    if (s == SEC_E_OK) break;
    if (s == SEC_I_CONTINUE_NEEDED && inlen) continue;
    { int r = recv(f, in + inlen, (int)(sizeof in - inlen), 0); if (r <= 0) { printf("refused by server\n"); return 1; } inlen += (DWORD)r; }
  }
  { SecPkgContext_CipherInfo ci; memset(&ci, 0, sizeof ci); ci.dwVersion = SECPKGCONTEXT_CIPHERINFO_V1; s = QueryContextAttributesA(&x, SECPKG_ATTR_CIPHER_INFO, &ci); if (s == SEC_E_OK) printf("OK %ls\n", ci.szCipherSuite); else printf("OK (no name 0x%08lx)\n", (unsigned long)s); }
  return 0;
}
