# Proposed Dataset Statistics

## SQLite Database Summary

| dataset | size_bytes | session_rows | flow_id_rows | flow_id_label_count | flow_id_directional_unique_keys | flow_id_directional_mixed_label_keys |
| --- | --- | --- | --- | --- | --- | --- |
| CICIDS2017 | 3590455296 | 120000 | 2827677 | 15 | 1456266 | 13069 |
| UNSW-NB15 | 16273387520 | 2001479 | 2036885 | 10 | 1956109 | 309 |
| CICDDoS2019 | 61969158144 | 46090673 | 70427637 | 19 | 46127849 | 2674490 |

## Packet-Backed Pickle Summary by Dataset and Transport

| dataset | transport | flows | packets | unique_labels | payload_packets | packets_per_flow_mean | packets_per_flow_p95_sampled | mixed_label_flows |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CICDDoS2019 | TCP | 220756 | 1816483 | 13 | 1657221 | 8.2285 | 31.0000 | 0 |
| CICDDoS2019 | UDP | 1026677 | 9126536 | 13 | 9126536 | 8.8894 | 40.0000 | 0 |
| CICIDS2017 | TCP | 337937 | 4857256 | 14 | 2554863 | 14.3733 | 18.0000 | 0 |
| CICIDS2017 | UDP | 9729 | 36723 | 1 | 36723 | 3.7746 | 6.0000 | 0 |
| UNSW-NB15 | TCP | 61836 | 5012241 | 10 | 3548416 | 81.0570 | 196.0000 | 0 |
| UNSW-NB15 | UDP | 37850 | 134497 | 9 | 134497 | 3.5534 | 8.0000 | 0 |

## Packet-Backed Pickle Label Coverage

| dataset | label | flows | packets | payload_packets | payload_bytes | packets_per_flow_mean | duration_seconds_mean |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CICDDoS2019 | benign | 39141 | 1259264 | 1113444 | 649575086 | 32.1725 | 32.4374 |
| CICDDoS2019 | drdos_dns | 124023 | 439741 | 439545 | 425188236 | 3.5456 | 0.0016 |
| CICDDoS2019 | drdos_ldap | 103717 | 208126 | 208000 | 304521150 | 2.0067 | 0.0004 |
| CICDDoS2019 | drdos_mssql | 102174 | 204698 | 204642 | 117922330 | 2.0034 | 0.0050 |
| CICDDoS2019 | drdos_netbios | 114880 | 230742 | 230544 | 53548582 | 2.0085 | 0.0268 |
| CICDDoS2019 | drdos_ntp | 100465 | 6452302 | 6448392 | 2819471322 | 64.2244 | 0.0233 |
| CICDDoS2019 | drdos_snmp | 129288 | 259468 | 259136 | 359366152 | 2.0069 | 0.0015 |
| CICDDoS2019 | drdos_ssdp | 101152 | 376915 | 376591 | 141065680 | 3.7262 | 0.0831 |
| CICDDoS2019 | drdos_udp | 101471 | 386512 | 386074 | 140739902 | 3.8091 | 0.0921 |
| CICDDoS2019 | mssql | 8 | 16 | 16 | 7992 | 2.0000 | 0.0000 |
| CICDDoS2019 | syn | 109596 | 376346 | 376306 | 2279838 | 3.4339 | 10.6005 |
| CICDDoS2019 | tftp | 121108 | 482796 | 481520 | 218033536 | 3.9865 | 5.0213 |
| CICDDoS2019 | udp-lag | 100116 | 259897 | 258059 | 24344014 | 2.5960 | 0.8727 |
| CICDDoS2019 | webddos | 294 | 6196 | 1488 | 1142904 | 21.0748 | 6.9828 |
| CICIDS2017 | benign | 29391 | 595022 | 443992 | 341306005 | 20.2450 | 17.6500 |
| CICIDS2017 | bot | 2897 | 22305 | 17938 | 10574895 | 7.6993 | 0.0907 |
| CICIDS2017 | ddos | 41850 | 538617 | 454887 | 487849279 | 12.8702 | 6.6888 |
| CICIDS2017 | dos goldeneye | 11803 | 161515 | 41129 | 113459424 | 13.6842 | 17.4799 |
| CICIDS2017 | dos hulk | 217794 | 3067263 | 1332053 | 2608952888 | 14.0833 | 0.8162 |
| CICIDS2017 | dos slowhttptest | 7592 | 53128 | 8551 | 4709369 | 6.9979 | 43.8880 |
| CICIDS2017 | dos slowloris | 10214 | 78841 | 44361 | 8709127 | 7.7189 | 34.2286 |
| CICIDS2017 | ftp-patator | 2487 | 69189 | 39490 | 790259 | 27.8203 | 8.9721 |
| CICIDS2017 | infiltration | 30 | 59740 | 59715 | 13740620 | 1991.3333 | 101.5623 |
| CICIDS2017 | portscan | 20412 | 43195 | 30700 | 1869468 | 2.1162 | 0.0180 |
| CICIDS2017 | ssh-patator | 2920 | 160029 | 89906 | 13816924 | 54.8045 | 12.1531 |
| CICIDS2017 | web attack - brute force | 225 | 36352 | 23256 | 13351094 | 161.5644 | 21.6160 |
| CICIDS2017 | web attack - sql injection | 12 | 124 | 25 | 30154 | 10.3333 | 5.0237 |
| CICIDS2017 | web attack - xss | 39 | 8659 | 5583 | 6362223 | 222.0256 | 48.4739 |
| UNSW-NB15 | analysis | 432 | 8266 | 3751 | 540450 | 19.1343 | 1.6810 |
| UNSW-NB15 | backdoor | 347 | 6484 | 3263 | 574710 | 18.6859 | 0.9142 |
| UNSW-NB15 | dos | 3584 | 636962 | 561487 | 575987470 | 177.7238 | 3.1027 |
| UNSW-NB15 | exploits | 20002 | 1855285 | 1568665 | 1549573603 | 92.7550 | 1.7536 |
| UNSW-NB15 | fuzzers | 19777 | 407404 | 252251 | 138990271 | 20.5999 | 1.6816 |
| UNSW-NB15 | generic | 22158 | 272688 | 238178 | 209162092 | 12.3065 | 0.3375 |
| UNSW-NB15 | normal | 20089 | 1803486 | 982365 | 823157178 | 89.7748 | 0.4611 |
| UNSW-NB15 | reconnaissance | 11628 | 129222 | 55850 | 2194492 | 11.1130 | 0.5724 |
| UNSW-NB15 | shellcode | 1511 | 13983 | 6252 | 449268 | 9.2541 | 0.3629 |
| UNSW-NB15 | worms | 158 | 12958 | 10851 | 12187813 | 82.0127 | 1.2980 |
