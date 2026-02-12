# Network Architecture

## Servers

| Host | IP | Role |
|------|-----|------|
| app-server-01 | 192.168.78.150 | Application server |
| app-server-02 | 192.168.78.151 | Application server |
| db-primary | 192.168.78.200 | Database primary |
| db-replica | 192.168.78.201 | Database replica |
| proxy-01 | 192.168.78.10 | Reverse proxy |

## Network Segments

- Application VLAN: 192.168.78.0/24
- Management VLAN: 192.168.79.0/24
- Storage VLAN: 10.10.50.0/24

## DNS

Internal domain: lab.internal
Nameserver: 192.168.78.1

## Access

SSH to app-server-01:

    ssh admin@192.168.78.150

Management interface:

    https://192.168.79.253:8006

## Docker Host

Container registry at 192.168.78.181:5000
