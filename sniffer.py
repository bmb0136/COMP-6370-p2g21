from pylibpcap.pcap import sniff

print("Start sniffing")

for plen, t, buf in sniff("wlo1", promisc=1):
    print("[+]: Payload len=", plen)
    print("[+]: Time", t)
    print("[+]: Payload", buf)
