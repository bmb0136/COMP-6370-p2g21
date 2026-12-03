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

int sniffer_init() {
  if (pcap_init(PCAP_CHAR_ENC_LOCAL, errbuf)) {
    fprintf(stderr, "Failed to init libpcap: %s\n", errbuf);
    return 0;
  }
  
  return 1;
}

void* sniffer_start(const char *ifaceName) {
  pcap_if_t *device = NULL;
  if (pcap_findalldevs(&device, errbuf)) {
    fprintf(stderr, "Failed to get pcap devices: %s\n", errbuf);
    return NULL;
  }

  pcap_if_t *devices = device;
  while (device) {
    if (!strcmp(device->name, ifaceName)) {
      break;
    }

    device = device->next;
  }

  if (!device) {
    fprintf(stderr, "Failed to find device %s\n", ifaceName);
    return NULL;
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

int sniffer_read(void *state, const unsigned char** data, size_t *length) {
  SnifferState *s = state;

  struct pcap_pkthdr *header = NULL;
  if (pcap_next_ex(s->pcap, &header, data) != 1) {
    pcap_perror(s->pcap, "Failed to read packet");
    return 0;
  }

  *length = header->caplen;
  return 1;
}

void sniffer_close(void *state) {
  SnifferState *s = state;

  pcap_close(s->pcap);
  pcap_freealldevs(s->devices);
  free(s);
}
