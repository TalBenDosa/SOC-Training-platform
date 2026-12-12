# Windows Server DHCP audit log: log schema card

One comma-separated line per DHCP server event, written to `%windir%\System32\dhcp\DhcpSrvLog-<Day>.log`.
Text-native (CSV). Checked 2026-12-12. Module: `windows_dhcp` (src/lib/logs/native/sources/windows_dhcp.ts).

## 1. Official sources

- Event ids and their meaning (10 new lease, 11 renewal, 12 release, 15 denied ...):
  https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd759178(v=ws.11)
- IPv4 header of current Windows Server versions: https://docs.nxlog.com/integrate/windows-dhcp-server.html

## 2. Native format

Header: `ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name, TransactionID, QResult,Probationtime, CorrelationID,Dhcid,VendorClass(Hex),VendorClass(ASCII),UserClass(Hex),UserClass(ASCII),RelayAgentInformation,DnsRegError`.
`Date` is MM/DD/YY and `Time` HH:MM:SS in the server's local time; `MAC Address` is 12 hex digits with no
separators; `Host Name` is the name the client registered (the full name for a domain member). The platform shows
the line as a flat object keyed by the header's own names, with the CSV line beside it.

## 3. Sample (event 11, a renewal)

```
11,01/01/26,08:31:58,Renew,10.10.20.14,WS-FIN-2847.nexacorp.com,005056A1B2C3,,2731964012,0,,,,0x4D53465420352E30,MSFT 5.0,,,,0
```

```json
{
  "ID": "11",
  "Date": "01/01/26",
  "Time": "08:31:58",
  "Description": "Renew",
  "IP Address": "10.10.20.14",
  "Host Name": "WS-FIN-2847.nexacorp.com",
  "MAC Address": "005056A1B2C3",
  "User Name": "",
  "TransactionID": "2731964012",
  "QResult": "0",
  "Probationtime": "",
  "CorrelationID": "",
  "Dhcid": "",
  "VendorClass(Hex)": "0x4D53465420352E30",
  "VendorClass(ASCII)": "MSFT 5.0",
  "UserClass(Hex)": "",
  "UserClass(ASCII)": "",
  "RelayAgentInformation": "",
  "DnsRegError": "0"
}
```
