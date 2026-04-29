
from scapy.all import sniff,IP,TCP,UDP,Raw

count = 0

def protocol_name(num):
    if num == 1:
        return"ICMP"
    elif num == 6:
        return"TCP"
    elif num == 17:
       return"UDP"
    elif num == 47:
        return"GRE"
    elif num == 50:
        return"ESP"
    else:
        return"UNKNOWN"
    
def packet_info(packet):
    global count 
    count += 1

    if packet.haslayer(IP):
        ip = packet[IP]

        print("\nPacket Number:",count)
        print("Source IP:",ip.src)
        print("Destination IP:",ip.dst)
        print("Protocol:",protocol_name(ip.proto))

        if packet.haslayer(TCP):
            print("TCP ports:",packet[TCP].sport, "->", packet[TCP].dport)
        
        if packet.haslayer(UDP):
            print("UDP ports:", packet[UDP].sport, "->" , packet[UDP].dport)

        if packet.haslayer(Raw):
            print("Data:",packet[Raw].load[:30].decode(errors="ignore"))

        print("="*30)


print("Starting Network Sniffer...")
print("Stop using CTRL + C")

try:
    sniff(filter="ip",prn=packet_info, store=False)

except KeyboardInterrupt:
    print("\nStopped Successfully")
    print("Total packet Captured:",count)

except Exception as e:
    print("Error:",e)
    print("Run program as Administrator")







