#include <assert.h>
#include <pcap/pcap.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char errbuf[PCAP_ERRBUF_SIZE] = { 0 };

typedef struct SnifferState {
  pcap_t *pcap;
  pcap_if_t *devices;
} SnifferState;

void* init_sniffer(const char *ifaceName) {
  if (pcap_init(PCAP_CHAR_ENC_LOCAL, errbuf)) {
    fprintf(stderr, "Failed to init libpcap: %s\n", errbuf);
    return NULL;
  }

  pcap_if_t *device = NULL;
  if (pcap_findalldevs(&device, errbuf)) {
    fprintf(stderr, "Failed to get pcap devices: %s\n", errbuf);
    return NULL;
  }

  pcap_if_t *devices = device;
  while (device) {
    if (0 == strcmp(device->name, ifaceName)) {
      break;
    }

    puts(device->name);
    device = device->next;
  }

  SnifferState *state = malloc(sizeof(SnifferState));
  if (!state) {
    fprintf(stderr, "Failed to alloc sniffer state\n");
    pcap_freealldevs(devices);
    return NULL;
  }

  state->pcap = pcap_open_live(device->name, 262144, 0, 1000, errbuf);
  if (!state->pcap) {
    fprintf(stderr, "Failed to get pcap devices: %s\n", errbuf);
    pcap_freealldevs(devices);
    return NULL;
  }

  state->devices = devices;

  return state;
}

int readPacket(void *state, const unsigned char* data, size_t *length, size_t *timeMillis) {
  SnifferState *s = state;

  struct pcap_pkthdr *header = NULL;
  if (pcap_next_ex(s->pcap, &header, &data)) {
    return 0;
  }

  *length = header->caplen;
  *timeMillis = (header->ts.tv_sec * 1000) + (header->ts.tv_usec / 1000);
  return 1;
}

void close_sniffer(void *state) {
  SnifferState *s = state;

  pcap_close(s->pcap);
  pcap_freealldevs(s->devices);
  free(s);
}
