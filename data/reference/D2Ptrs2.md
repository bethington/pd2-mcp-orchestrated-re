# Diablo 2 Function and Variable Pointers Reference (Simple Format)

This document provides a simplified, human-readable reference for all function pointers, variable pointers, and assembly pointers defined in `D2Ptrs.h` for Diablo 2 v1.13c. It is intended for quick lookup and reverse engineering.

---

## DLL Modules
| DLL | Number | Description |
|-----|--------|-------------|
| D2CLIENT | 0 | Main game client |
| D2COMMON | 1 | Common game functions |
| D2GFX    | 2 | Graphics rendering |
| D2LANG   | 3 | Language/localization |
| D2WIN    | 4 | Window management |
| D2NET    | 5 | Network communication |
| D2GAME   | 6 | Game server logic |
| D2LAUNCH | 7 | Game launcher |
| FOG      | 8 | External library |
| BNCLIENT | 9 | Battle.net client |
| STORM    | 10| External library |
| D2CMP    | 11| Compression library |
| D2MULTI  | 12| Multiplayer functions |

---

## Function Pointers
### D2Client.dll
| Name | Signature | Offset | Description |
|------|-----------|--------|-------------|
| GetPlayerUnit | UnitAny* __stdcall () | 0xA4D60 | Get the player's unit |
| GetSelectedUnit | UnitAny* __stdcall () | 0x51A80 | Get currently selected unit |
| SetSelectedUnit_I | void __fastcall (UnitAny *pUnit) | 0x51860 | Set selected unit |
| GetDifficulty | BYTE __stdcall () | 0x41930 | Get game difficulty |
| GetGameInfo | GameStructInfo* __stdcall () | 0x108B0 | Get game information |
| GetUnitX | int __fastcall (UnitAny* pUnit) | 0x1630 | Get unit X coordinate |
| GetUnitY | int __fastcall (UnitAny* pUnit) | 0x1660 | Get unit Y coordinate |
| GetPlayerXOffset | int __stdcall () | 0x3F6C0 | Get player X offset |
| GetPlayerYOffset | int __stdcall () | 0x3F6D0 | Get player Y offset |
| GetMouseXOffset | DWORD __fastcall () | 0x3F6C0 | Get mouse X offset |
| GetMouseYOffset | DWORD __fastcall () | 0x3F6D0 | Get mouse Y offset |
| Attack | VOID __stdcall (AttackStruct* Attack, BOOL AttackingUnit) | 0x1A060 | Perform attack |
| GameShowAttack | DWORD __stdcall (UnitAny* pUnit, DWORD dwSpell, DWORD dwSkillLevel, DWORD _1) | 0xA2C90 | Show attack animation |
| GetUnitHPPercent | DWORD __fastcall (DWORD dwUnitId) | 0x21590 | Get unit HP percentage |
| GetMercUnit | UnitAny* __fastcall () | 0x97CD0 | Get mercenary unit |
| PrintGameString | void __stdcall (wchar_t *wMessage, int nColor) | 0x7D850 | Print message to game chat |
| PrintPartyString | void __stdcall (wchar_t *wMessage, int nColor) | 0x7D610 | Print message to party chat |
| PrintGameString2 | void __stdcall (char *szMessage) | 0x7F780 | Print ASCII message |
| DrawRectFrame | VOID __fastcall (DWORD Rect) | 0xBE4C0 | Draw rectangle frame |
| TakeScreenshot | void __fastcall () | 0x17EB0 | Take game screenshot |
| GetItemName | BOOL __stdcall (UnitAny* pItem, wchar_t* wBuffer, DWORD dwSize) | 0x914F0 | Get item name |
| GetItemNameString | void __stdcall (UnitAny *pItem, wchar_t *wItemName, int nLen) | 0x914F0 | Get item name string |
| GetCursorItem | UnitAny* __fastcall () | 0x16020 | Get item under cursor |
| LeftClickItem | VOID __stdcall (UnitAny* pPlayer, Inventory* pInventory, INT x, INT y, DWORD dwClickType, InventoryLayout* pLayout, DWORD Location) | 0x96AA0 | Left-click on item |
| AcceptTrade | VOID __fastcall () | 0x59600 | Accept trade |
| CancelTrade | VOID __fastcall () | 0x8CB90 | Cancel trade |
| CloseNPCInteract | VOID __fastcall () | 0x48350 | Close NPC interaction |
| CloseInteract | VOID __fastcall () | 0x43870 | Close interaction |
| GetCurrentInteractingNPC | UnitAny* __fastcall () | 0x7C5C0 | Get current NPC |
| GetAutomapSize | DWORD __stdcall () | 0x5F970 | Get automap size |
| NewAutomapCell | AutomapCell* __fastcall () | 0x5F6B0 | Create new automap cell |
| AddAutomapCell | void __fastcall (AutomapCell *aCell, AutomapCell **node) | 0x61320 | Add automap cell |
| RevealAutomapRoom | void __stdcall (Room1 *pRoom1, DWORD dwClipFlag, AutomapLayer *aLayer) | 0x62580 | Reveal automap room |
| InitAutomapLayer_I | AutomapLayer* __fastcall (DWORD nLayerNo) | 0x62710 | Initialize automap layer |
| RecvCommand07 | void __fastcall (BYTE *cmdbuf) | 0xAC3D0 | Receive network command 07 |
| RecvCommand08 | void __fastcall (BYTE *cmdbuf) | 0xAC440 | Receive network command 08 |
| ChatBoxHandler | DWORD __stdcall (MSG* pMsg) | 0x70C40 | Handle chat box messages |

### D2COMMON
| Name | Signature | Offset | Description |
|------|-----------|--------|-------------|
| GetUnitStat | DWORD __stdcall (UnitAny* pUnit, DWORD dwStat, DWORD dwStat2) | -10973 | Get unit stat value |
| GetUnitState | INT __stdcall (LPUNITANY Unit, DWORD State) | -10494 | Get unit state |
| GetRoomFromUnit | Room1* __stdcall (UnitAny * ptUnit) | -10331 | Get room from unit |
| GetLevel | Level * __fastcall (ActMisc *pMisc, DWORD dwLevelNo) | -10207 | Get level information |
| GetLevelTxt | LevelTxt * __stdcall (DWORD levelno) | -10014 | Get level text data |
| InitLevel | void __stdcall (Level *pLevel) | -10322 | Initialize level |
| AddRoomData | void __stdcall (Act * ptAct, int LevelId, int Xpos, int Ypos, Room1 * pRoom) | -10401 | Add room data |
| RemoveRoomData | void __stdcall (Act * ptAct, int LevelId, int Xpos, int Ypos, Room1 * pRoom) | -11099 | Remove room data |
| GetMonsterTxt | MonsterTxt * __fastcall (DWORD monno) | 0x1230 | Get monster text data |
| GetItemText | ItemTxt* __stdcall (DWORD itemno) | -10695 | Get item text data |
| GetObjectTxt | ObjectTxt * __stdcall (DWORD objno) | -10688 | Get object text data |
| AbsScreenToMap | void __stdcall (long *pX, long *pY) | -10474 | Convert screen to map coordinates |
| MapToAbsScreen | void __stdcall (LONG * X, LONG * Y) | -11087 | Convert map to screen coordinates |
| CheckCollision | DWORD __stdcall (LPROOM1 pRoom, DWORD X, DWORD Y, DWORD dwBitMask) | -10482 | Check collision at position |

### D2GFX
| Name | Signature | Offset | Description |
|------|-----------|--------|-------------|
| GetHwnd | HWND __stdcall () | -10048 | Get game window handle |
| DrawLine | void __stdcall (int X1, int Y1, int X2, int Y2, DWORD dwColor, DWORD dwUnk) | -10010 | Draw line |
| DrawRectangle | VOID __stdcall (INT x1, INT y1, INT x2, INT y2, DWORD color, DWORD trans) | -10014 | Draw rectangle |

### D2WIN
| Name | Signature | Offset | Description |
|------|-----------|--------|-------------|
| DrawText | void __fastcall (wchar_t *wStr, int xPos, int yPos, DWORD dwColor, DWORD dwUnk) | -10150 | Draw text |
| GetTextSize | DWORD __fastcall (wchar_t *wStr, DWORD* dwWidth, DWORD* dwFileNo) | -10177 | Get text size |
| SetFont | DWORD __fastcall (DWORD dwSize) | -10184 | Set font |
| SetTextSize | DWORD __fastcall (DWORD dwSize) | -10184 | Set text size |
| GetTextWidthFileNo | DWORD __fastcall (WCHAR * wStr, DWORD* dwWidth, DWORD* dwFileNo) | -10177 | Get text width |

### D2NET
| Name | Signature | Offset | Description |
|------|-----------|--------|-------------|
| SendPacket | void __stdcall (DWORD aLen, DWORD arg1, BYTE* aPacket) | -10024 | Send network packet |
| ReceivePacket | void __stdcall (BYTE *aPacket, DWORD aLen) | 0x6BD0 | Receive network packet |
| ReceivePacket_I | void __stdcall (BYTE *aPacket, DWORD aLen) | -10033 | Receive network packet (internal) |

### D2LANG
| Name | Signature | Offset | Description |
|------|-----------|--------|-------------|
| GetLocaleText | wchar_t* __fastcall (WORD nLocaleTxtNo) | -10003 | Get localized text |

### BNCLIENT
| Name | Signature | Offset | Description |
|------|-----------|--------|-------------|
| SendBNMessage | void __fastcall (LPSTR lpMessage) | 0xC400 | Send Battle.net message |

---

## Variable Pointers
### D2CLIENT
| Name | Type | Offset | Description |
|------|------|--------|-------------|
| PlayerUnit | UnitAny * | 0x11BBFC | Pointer to player unit |
| PlayerUnitList | RosterUnit * | 0x11BC14 | Player unit list |
| PlayerArea | int | 0x11C34C | Current player area |
| GameInfo | GameStructInfo * | 0x11B980 | Game information structure |
| MouseX | DWORD | 0x11B828 | Mouse X coordinate |
| MouseY | DWORD | 0x11B824 | Mouse Y coordinate |
| MouseOffsetX | int | 0x119960 | Mouse X offset |
| MouseOffsetY | int | 0x11995C | Mouse Y offset |
| ScreenSizeX | DWORD | 0xDBC48 | Screen width |
| ScreenSizeY | DWORD | 0xDBC4C | Screen height |
| Ping | DWORD | 0x119804 | Network ping |
| FPS | DWORD | 0x11C2AC | Frames per second |
| Skip | DWORD | 0x119810 | Frame skip counter |
| MapId | DWORD | 0x11C3BC | Current map ID |
| SelectedInvItem | UnitAny* | 0x11BC38 | Selected inventory item |
| bWeapSwitch | DWORD | 0x11BC94 | Weapon switch state |
| FirstAutomapLayer | AutomapLayer * | 0x11C1C0 | First automap layer |
| AutomapLayer | AutomapLayer * | 0x11C1C4 | Current automap layer |
| AutomapOn | DWORD | 0xFADA8 | Automap enabled state |
| AutomapMode | int | 0xF16B0 | Automap mode |
| AutomapYPosition | int | 0x11C21C | Automap Y position |
| Offset | POINT | 0x11C1F8 | Screen offset |
| Divisor | int | 0xF16B0 | Screen divisor |
| WaypointTab | DWORD | 0xFCDD6 | Waypoint tab state |
| QuestTab | DWORD | 0x123395 | Quest tab state |
| xShake | int | 0x11BF00 | Screen shake X |
| yShake | int | 0x10B9DC | Screen shake Y |

### D2WIN
| Name | Type | Offset | Description |
|------|------|--------|-------------|
| FirstControl | Control* | 0x214A0 | First UI control |

---

## Assembly Pointers
### D2MULTI
| Name | Offset | Description |
|------|--------|-------------|
| JoinGame_I | 0xCBD0 | Join game function (internal) |
| JoinGame_II | 0x11DA0 | Join game function (external) |
| WaitBox | 0xAA60 | Wait dialog box |

### D2CLIENT
| Name | Offset | Description |
|------|--------|-------------|
| GetUnitFromId_I | 0x10A608 | Get unit by ID (internal) |
| GetUnitFromId_II | 0xA4E20 | Get unit by ID (external) |
| GetUnitName_I | 0xA5D90 | Get unit name (internal) |

---

## Macro Definitions (Simplified)
- Player unit: `#define D2CLIENT_PlayerUnit *p_D2CLIENT_PlayerUnit`
- Mouse coordinates: `#define MouseX (*p_D2CLIENT_MouseX)`
- Get unit stat: `#define GetUnitStat(Unit, Stat) (D2COMMON_GetUnitStat(Unit, Stat, 0))`
- Get unit state: `#define GetUnitState(Unit, State) (D2COMMON_GetUnitState(Unit, State))`
- Get unit by ID: `#define GetUnit(ID, Type) (GetUnitSTUB(ID, Type))`
- Get unit name: `#define GetUnitName(X) (wchar_t*)GetUnitNameSTUB((DWORD)X)`
- Ping: `#define Ping (*p_D2CLIENT_Ping)`
- FPS: `#define FPS (*p_D2CLIENT_FPS)`
- AutoMapLayer: `#define AutoMapLayer (*p_D2CLIENT_AutomapLayer)`
- Get UI var: `#define GetUIVar(UI) (GetUIVarSTUB(UI))`

---

## Usage Examples (Simple)
- Get player unit: `UnitAny* player = D2CLIENT_GetPlayerUnit();`
- Get player position: `int playerX = D2CLIENT_GetUnitX(player);`
- Get player stats: `DWORD strength = D2COMMON_GetUnitStat(player, STAT_STRENGTH, 0);`
- Get mouse position: `DWORD mouseX = MouseX;`
- Send packet: `D2NET_SendPacket(sizeof(packet), 0, packet);`
- Print message: `D2CLIENT_PrintGameString(L"Hello World!", 0);`
- Get item name: `D2CLIENT_GetItemName(cursorItem, itemName, sizeof(itemName));`

---

## Version Information
- Target Version: Diablo 2 v1.13c (Resurrected)
- Last Updated: All offsets marked as "Updated 1.13c"
- Compatibility: Specific to Diablo 2 v1.13c client

---

## Notes
- Negative offsets indicate external DLL imports.
- Functions use __stdcall, __fastcall, or __cdecl conventions.
- Most functions are not thread-safe.
- Pointers valid only during game execution.
- Offsets are version-dependent.

---

This document is a simplified reference for quick lookup and reverse engineering. For full details, see the original `D2Ptrs.h` and the comprehensive markdown reference.
