/* A harmless stand-in for a crypto miner. It does what a miner looks like
 * from the kernel: it is a dropped ELF binary called xmrig, it opens a TCP
 * connection to a "pool", sends a Stratum login line, and burns one CPU for
 * a few seconds. It mines nothing.
 * Usage: xmrig -o stratum+tcp://HOST:PORT -u WALLET -t SECONDS */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
  const char *url = NULL, *user = "x";
  int secs = 5;
  for (int i = 1; i + 1 < argc; i++) {
    if (!strcmp(argv[i], "-o")) url = argv[++i];
    else if (!strcmp(argv[i], "-u")) user = argv[++i];
    else if (!strcmp(argv[i], "-t")) secs = atoi(argv[++i]);
  }
  if (!url || strncmp(url, "stratum+tcp://", 14)) {
    fprintf(stderr, "need -o stratum+tcp://HOST:PORT\n");
    return 2;
  }
  char host[64] = {0};
  const char *hp = url + 14, *colon = strchr(hp, ':');
  if (!colon || colon - hp >= (long)sizeof(host)) return 2;
  memcpy(host, hp, colon - hp);
  struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(atoi(colon + 1))};
  if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) return 2;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
    perror("connect");
    return 3;
  }
  char line[256];
  int n = snprintf(line, sizeof(line),
                   "{\"id\":1,\"method\":\"login\",\"params\":{\"login\":\"%s\",\"agent\":\"xmrig/6.22\"}}\n", user);
  if (write(fd, line, n) != n) return 4;
  volatile unsigned long x = 0;
  time_t end = time(NULL) + secs;
  while (time(NULL) < end)
    for (int i = 0; i < 1000000; i++) x += i * 2654435761u;
  close(fd);
  printf("hashed %lu\n", (unsigned long)(x & 0xffff));
  return 0;
}
