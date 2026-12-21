# SMARTon · 47 kartın sahip ve önkoşul haritası

P17 görev kuyruğundan üretilmiştir; geçiş koşulu eklemez veya kaldırmaz. Hazırlık dalı hiçbir işi aktive etmez. Topolojik sıra, takvim vaadi değil önkoşul sırasıdır.

| Kart | İşçi | Önkoşullar | Topolojik sıra | Plan günü | Test |
|---|---|---|---|---|---|
| W01 | [D01](D01.md) | K00 | 1 | 1 | T26 |
| W02 | [D04](D04.md) | W01 | 2 | 1 | T18, T34 |
| W03 | [D07](D07.md) | W01 | 2 | 1 | T22 |
| W05 | [D03](D03.md) | W02, W03 | 3 | 2 | İnceleme/kanıt |
| W04 | [D02](D02.md) | W02, W03, W05 | 4 | 2 | İnceleme/kanıt |
| W06 | [D11](D11.md) | W04, W05 | 5 | 3 | T17, T23, T32 |
| W07 | [D04](D04.md) | W04, W05 | 5 | 3 | T18, T34, T36 |
| W08 | [D09](D09.md) | W06, W07 | 6 | 4 | T01, T33 |
| W09 | [D05](D05.md) | W06, W07 | 6 | 4 | T17, T18, T35 |
| W10 | [D10](D10.md) | W08, W09 | 7 | 5 | T27, T32 |
| W11 | [D06](D06.md) | W07, W09 | 7 | 5 | T20, T36 |
| W12 | [D08](D08.md) | W03, W07, W08 | 7 | 6 | T22, T38 |
| W13 | [D12](D12.md) | W08, W09, W10, W11 | 8 | 6 | T01, T17, T18, T20, T26, T32, T33, T36 |
| W14 | [D03](D03.md) | W06, W07, W10, W11, W12, W13 | 9 | 7 | İnceleme/kanıt |
| W15 | [D10](D10.md) | W14 | 10 | 8 | T02, T03, T07, T16, T34 |
| W16 | [D05](D05.md) | W14 | 10 | 8 | T18, T35 |
| W17 | [D05](D05.md) | W16 | 11 | 9 | T18, T35 |
| W18 | [D10](D10.md) | W15 | 11 | 9 | T05, T06, T30 |
| W19 | [D05](D05.md) | W17 | 12 | 10 | T04, T18, T29, T35 |
| W20 | [D10](D10.md) | W18 | 12 | 10 | T04, T08, T09, T10 |
| W21 | [D10](D10.md) | W20 | 13 | 11 | T11, T12, T13, T14, T15, T16, T31 |
| W22 | [D08](D08.md) | W12, W18, W19 | 13 | 11 | T22, T38 |
| W23 | [D09](D09.md) | W21, W11 | 14 | 12 | T24, T27, T28, T30, T33 |
| W24 | [D12](D12.md) | W16, W17, W19, W21, W22, W23 | 15 | 13 | T02, T03, T04, T05, T06, T07, T08, T09, T10, T11, T12, T13, T16, T27, T29, T30, T31, T35 |
| W25 | [D03](D03.md) | W24 | 16 | 14 | İnceleme/kanıt |
| W26 | [D06](D06.md) | W25 | 17 | 15 | T14, T19, T21 |
| W27 | [D04](D04.md) | W25 | 17 | 15 | T21, T34 |
| W28 | [D06](D06.md) | W26, W27 | 18 | 16 | T12, T14, T19, T20, T36 |
| W29 | [D10](D10.md) | W28 | 19 | 17 | T12, T13, T19, T25 |
| W30 | [D08](D08.md) | W26, W27 | 18 | 17 | T15, T21, T38, T39 |
| W31 | [D09](D09.md) | W29, W30 | 20 | 18 | T27, T28, T33 |
| W32 | [D05](D05.md) | W28, W31 | 21 | 19 | T20, T29, T31, T35 |
| W33 | [D12](D12.md) | W30, W31, W32 | 22 | 20 | T12, T14, T15, T19, T20, T21, T25, T28, T29, T31, T36 |
| W34 | [D03](D03.md) | W33 | 23 | 21 | İnceleme/kanıt |
| W35 | [D11](D11.md) | W34 | 24 | 22 | T23, T24, T37 |
| W36 | [D09](D09.md) | W34 | 24 | 22 | T24, T27, T33 |
| W37 | [D06](D06.md) | W35, W36 | 25 | 23 | T30, T36, T39 |
| W38 | [D07](D07.md) | W30, W34 | 24 | 23 | T22, T38 |
| W39 | [D08](D08.md) | W35, W38 | 25 | 24 | T27, T31, T38 |
| W40 | [D12](D12.md) | W35, W36, W37, W39 | 26 | 25 | T01, T02, T03, T04, T05, T06, T07, T08, T09, T10, T11, T12, T13, T14, T15, T16, T17, T18, T19, T20, T21, T22, T23, T24, T25, T26, T27, T28, T29, T30, T31, T32, T33, T34, T35, T36, T37, T38, T39 |
| W41 | [D11](D11.md) | W40 | 27 | 26 | T23, T27, T37, T40 |
| W42 | [D03](D03.md) | W40, W41 | 28 | 27 | T40 |
| W43 | [D02](D02.md) | W42 | 29 | 28 | İnceleme/kanıt |
| W44 | [D01](D01.md) | W01 | 2 | 29 | İnceleme/kanıt |
| W45 | [D03](D03.md) | W43, W44 | 30 | 35 | İnceleme/kanıt |
| W46 | [D11](D11.md) | W45 | 31 | 36 | T23, T37, T40 |
| W47 | [D01](D01.md) | W46 | 32 | 45 | İnceleme/kanıt |

Doğrulama: 47 tekil kart, 12 tekil sahip, her kartın önkoşulu önce tanımlı. Çalıştırılmış görev/test sayısı bu hazırlık için sıfır.
