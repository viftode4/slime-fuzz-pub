/* Multi-call curl easy-API harness: option churn (frozen string lists), duphandle,
 * mime with user headers, and a real transfer over a socketpair fed with fuzz bytes.
 * Targets state across setopt/dup/perform that single-shot curl-fuzzer harnesses skip. */
#include <curl/curl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <fcntl.h>

static int g_peer = -1;
static curl_socket_t opensock(void *u, curlsocktype p, struct curl_sockaddr *a) {
  (void)u; (void)p; (void)a;
  int sv[2];
  if(socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return CURL_SOCKET_BAD;
  g_peer = sv[1];
  fcntl(sv[1], F_SETFL, O_NONBLOCK);
  return sv[0];
}
static int sockopt(void *u, curl_socket_t s, curlsocktype p) { (void)u;(void)s;(void)p; return CURL_SOCKOPT_ALREADY_CONNECTED; }
static size_t wcb(char *p, size_t s, size_t n, void *u) { (void)p;(void)u; return s*n; }

struct rd { const uint8_t *d; size_t n, i; };
static uint8_t u8(struct rd *r) { return r->i < r->n ? r->d[r->i++] : 0; }
static const char *str(struct rd *r, char *buf, size_t cap) {
  size_t l = u8(r) % 40; if(l >= cap) l = cap-1;
  size_t k = 0; while(k < l && r->i < r->n) buf[k++] = (char)r->d[r->i++];
  buf[k] = 0; return buf;
}

static const CURLoption LISTOPTS[] = {
  CURLOPT_HTTPHEADER, CURLOPT_PROXYHEADER, CURLOPT_RESOLVE, CURLOPT_CONNECT_TO,
  CURLOPT_QUOTE, CURLOPT_POSTQUOTE, CURLOPT_PREQUOTE, CURLOPT_MAIL_RCPT,
  CURLOPT_HTTP200ALIASES, CURLOPT_TELNETOPTIONS };
static const char *URLS[] = { "http://a.test/x", "smtp://a.test/", "ftp://a.test/f", "http://a.test:81/y?z",
  "imap://a.test/INBOX", "telnet://a.test/", "https://a.test/", "http://u:p@a.test/" };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int init;
  if(!init) { curl_global_init(CURL_GLOBAL_NOTHING); init = 1; }
  if(size < 4) return 0;
  struct rd r = { data, size, 0 };
  CURL *h = curl_easy_init(), *h2 = NULL;
  if(!h) return 0;
  struct curl_slist *keep[4] = {0};
  curl_mime *mime = NULL;
  char buf[64];
  curl_easy_setopt(h, CURLOPT_OPENSOCKETFUNCTION, opensock);
  curl_easy_setopt(h, CURLOPT_SOCKOPTFUNCTION, sockopt);
  curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, wcb);
  curl_easy_setopt(h, CURLOPT_HEADERFUNCTION, wcb);
  curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, 300L);
  curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(h, CURLOPT_URL, URLS[u8(&r) % 8]);
  int ops = 0;
  while(r.i < r.n && ops++ < 60) {
    switch(u8(&r) % 9) {
    case 0: case 1: { /* set a list option, then maybe free the caller's slist (frozen copy must survive) */
      CURLoption o = LISTOPTS[u8(&r) % (sizeof LISTOPTS/sizeof *LISTOPTS)];
      struct curl_slist *l = NULL; int n = u8(&r) % 4;
      for(int i = 0; i < n; i++) l = curl_slist_append(l, str(&r, buf, sizeof buf));
      curl_easy_setopt(h, o, l);
      if(u8(&r) & 1) curl_slist_free_all(l); else { int k = u8(&r)%4; curl_slist_free_all(keep[k]); keep[k] = l; }
      break; }
    case 2: curl_easy_setopt(h, CURLOPT_URL, URLS[u8(&r) % 8]); break;
    case 3: { curl_easy_setopt(h, CURLOPT_HSTS, u8(&r)&1 ? "/dev/null" : NULL); break; }
    case 4: { /* mime with user headers */
      if(mime) { curl_easy_setopt(h, CURLOPT_MIMEPOST, NULL); curl_mime_free(mime); mime = NULL; }
      mime = curl_mime_init(h);
      int np = 1 + u8(&r) % 3;
      for(int i = 0; i < np; i++) {
        curl_mimepart *p = curl_mime_addpart(mime);
        curl_mime_data(p, str(&r, buf, sizeof buf), CURL_ZERO_TERMINATED);
        if(u8(&r)&1) curl_mime_name(p, str(&r, buf, sizeof buf));
        if(u8(&r)&1) curl_mime_type(p, str(&r, buf, sizeof buf));
        struct curl_slist *l = NULL; int n = u8(&r) % 3;
        for(int j = 0; j < n; j++) l = curl_slist_append(l, str(&r, buf, sizeof buf));
        { int own = u8(&r)&1; curl_mime_headers(p, l, own); if(!own) curl_slist_free_all(l); }
        if(u8(&r)&1) curl_mime_subparts(curl_mime_addpart(mime), curl_mime_init(h)) ;
      }
      curl_easy_setopt(h, CURLOPT_MIMEPOST, mime);
      break; }
    case 5: { CURL *d = curl_easy_duphandle(h); if(h2) curl_easy_cleanup(h2); h2 = d; break; }
    case 7: curl_easy_setopt(h, CURLOPT_AWS_SIGV4, u8(&r)&1 ? "aws:amz:us:s3" : NULL);
            curl_easy_setopt(h, CURLOPT_USERPWD, "u:p"); break;
    case 8: { /* perform with fuzz-fed peer */
      g_peer = -1;
      size_t l = u8(&r); if(l > r.n - r.i) l = r.n - r.i;
      curl_easy_setopt(h, CURLOPT_OPENSOCKETFUNCTION, opensock);
      /* preload response before connect via a lazily-created peer: write after open in a hook is not
         possible, so prefill using a pipe-less trick: send via peer once perform starts using a write callback */
      /* simple approach: run perform; peer gets created in opensock; feed by SO_SNDBUF after via multi */
      CURLM *m = curl_multi_init(); curl_multi_add_handle(m, h);
      int run = 1, it = 0, fed = 0;
      while(run && it++ < 50) {
        curl_multi_perform(m, &run);
        if(g_peer >= 0 && !fed) { ssize_t w = write(g_peer, r.d + r.i, l); (void)w; fed = 1; }
        int nf; curl_multi_poll(m, NULL, 0, 5, &nf);
      }
      curl_multi_remove_handle(m, h); curl_multi_cleanup(m);
      if(g_peer >= 0) close(g_peer);
      r.i += l;
      break; }
    }
  }
  if(mime) { curl_easy_setopt(h, CURLOPT_MIMEPOST, NULL); curl_mime_free(mime); }
  curl_easy_cleanup(h);
  if(h2) curl_easy_cleanup(h2);
  for(int i = 0; i < 4; i++) curl_slist_free_all(keep[i]);
  return 0;
}
