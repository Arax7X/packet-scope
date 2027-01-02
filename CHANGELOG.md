# Changelog

## Unreleased

- A PostgreSQL server on port 5432 that asks for the password as readable text is listed.
- A password in the address of a plain HTTP request, such as `/login?password=...`, is listed.
- A password sent as JSON over plain HTTP is listed with the unencrypted logins.
- Names seen in a capture can no longer add pictures, links or HTML to the Markdown report.
- Web form passwords are also found in fields such as `pass`, `j_password` and `user[password]`.
- SNMP community strings in traps (port 162) are reported.
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- SNMP 1 and 2c community strings on the wire are reported.
- Passwords sent in unencrypted web forms are reported.
- Connections that send an HTTP Basic password or an SMTP login without TLS are listed. The password itself is never shown.
- MQTT and Redis without TLS are reported.
- Plain LDAP (port 389) connections are listed; they send simple-bind passwords as text.
- rexec and rlogin connections are listed as unencrypted logins.
- The unencrypted connection list leaves out refused connections, and includes sessions that were already open when the capture began.
- `.pcap.gz` files are read without unpacking them.
- Connections to FTP, Telnet, POP3 and IMAP are listed, since they usually carry the password as readable text.
- Lists the server names asked for in TLS connections, such as the HTTPS sites that were visited.
- The installed `packet-scope` command shows an error message for a missing or unsupported file instead of crashing.
- DNS names that differ only in capital letters are counted as one name.
- Packets with two VLAN tags (QinQ) and tagged packets in Linux cooked captures are no longer left out of the summary.
- Can be installed with pipx or pip, which adds a `packet-scope` command.
- `--markdown` prints the summary as tables.
- Lists possible port scans: one host opening TCP connections to 15 or more ports of another.
- Names asked for over DNS on TCP are listed, not only counted.
- Reads loopback captures from macOS and BSD (`tcpdump -i lo0`).
- ARP packets are counted instead of being left out of the protocol list.
- A DNS name cut off by a snap length is left out instead of being listed as a shorter name.
- Byte totals use the original packet length, so captures made with a snap length (`tcpdump -s`) are no longer undercounted.
- Reads pcapng files, the format Wireshark saves by default.
- IPv6 traffic now shows destination ports, DNS over TCP and ICMPv6, including behind extension headers.
- Control characters in DNS names are escaped, so a capture cannot send commands to the terminal.
- Reads "Linux cooked" captures, such as those from `tcpdump -i any`.
- `--top N` sets the number of rows per list.
- DNS queries over IPv6 are counted
- Later IPv4 fragments are no longer read as if they had ports
- A DNS answer is no longer counted as a second query
- A DNS name that points at itself no longer crashes the summary

## 0.1.1

- A cut-off capture is reported instead of looking complete
- IPv6 in raw IP captures is counted as IPv6

## 0.1.0

- Initial classic-PCAP protocol summary
- IPv4, IPv6, TCP, UDP, ICMP, and DNS counting
- Endpoint and DNS query summaries
