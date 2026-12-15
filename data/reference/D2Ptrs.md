# Diablo 2 Function and Variable Pointers Reference

## Overview

This document provides a comprehensive reference for Diablo 2 (D2) function pointers, variable pointers, and assembly pointers as defined in `D2Ptrs.h`. These pointers are essential for reverse engineering, modding, and analysis of the Diablo 2 game client and related DLLs.

**Target Version:** Diablo 2 v1.13c (Resurrected)
**Last Updated:** 1.13c offsets
**File:** `data/reference/D2Ptrs.h`

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [DLL Modules](#dll-modules)
3. [Function Pointers](#function-pointers)
4. [Variable Pointers](#variable-pointers)
5. [Assembly Pointers](#assembly-pointers)
6. [Macro Definitions](#macro-definitions)
7. [Usage Examples](#usage-examples)

## Architecture Overview

### Pointer Types

The D2Ptrs.h file defines three main types of pointers:

1. **Function Pointers (FUNCPTR)** - Pointers to game functions
2. **Variable Pointers (VARPTR)** - Pointers to global variables
3. **Assembly Pointers (ASMPTR)** - Direct memory addresses for assembly code

### Macro System

The file uses a sophisticated macro system to handle both definition and declaration modes:

```cpp
#ifdef _DEFINE_VARS
// Definition mode - creates actual pointers
#define FUNCPTR(d1,v1,t1,t2,o1) typedef t1 d1##_##v1##_t t2; d1##_##v1##_t *d1##_##v1 = (d1##_##v1##_t *)DLLOFFSET(d1,o1);
#else
// Declaration mode - creates extern declarations
#define FUNCPTR(d1,v1,t1,t2,o1) typedef t1 d1##_##v1##_t t2; extern d1##_##v1##_t *d1##_##v1;
#endif
```

### DLL Offset System

Functions use a DLL offset system:

```cpp
#define DLLOFFSET(a1,b1) ((DLLNO_##a1)|((b1)<<8))
```

This combines a DLL number with an offset within that DLL.

## DLL Modules

The following DLL modules are referenced:

| DLL Number | Module | Description |
|------------|--------|-------------|
| 0 | D2CLIENT | Main game client |
| 1 | D2COMMON | Common game functions |
| 2 | D2GFX | Graphics rendering |
| 3 | D2LANG | Language/localization |
| 4 | D2WIN | Window management |
| 5 | D2NET | Network communication |
| 6 | D2GAME | Game server logic |
| 7 | D2LAUNCH | Game launcher |
| 8 | FOG | External library |
| 9 | BNCLIENT | Battle.net client |
| 10 | STORM | External library |
| 11 | D2CMP | Compression library |
| 12 | D2MULTI | Multiplayer functions |

## Function Pointers

### D2Client.dll Functions

#### Game State & UI Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `GetPlayerUnit` | `UnitAny* __stdcall ()` | 0xA4D60 | Get the player's unit |
| `GetSelectedUnit` | `UnitAny* __stdcall ()` | 0x51A80 | Get currently selected unit |
| `SetSelectedUnit_I` | `void __fastcall (UnitAny *pUnit)` | 0x51860 | Set selected unit |
| `GetDifficulty` | `BYTE __stdcall ()` | 0x41930 | Get game difficulty |
| `GetGameInfo` | `GameStructInfo* __stdcall ()` | 0x108B0 | Get game information |

#### Player & Unit Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `GetUnitX` | `int __fastcall (UnitAny* pUnit)` | 0x1630 | Get unit X coordinate |
| `GetUnitY` | `int __fastcall (UnitAny* pUnit)` | 0x1660 | Get unit Y coordinate |
| `GetPlayerXOffset` | `int __stdcall ()` | 0x3F6C0 | Get player X offset |
| `GetPlayerYOffset` | `int __stdcall ()` | 0x3F6D0 | Get player Y offset |
| `GetMouseXOffset` | `DWORD __fastcall ()` | 0x3F6C0 | Get mouse X offset |
| `GetMouseYOffset` | `DWORD __fastcall ()` | 0x3F6D0 | Get mouse Y offset |

#### Combat & Interaction Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `Attack` | `VOID __stdcall (AttackStruct* Attack, BOOL AttackingUnit)` | 0x1A060 | Perform attack |
| `GameShowAttack` | `DWORD __stdcall (UnitAny* pUnit, DWORD dwSpell, DWORD dwSkillLevel, DWORD _1)` | 0xA2C90 | Show attack animation |
| `GetUnitHPPercent` | `DWORD __fastcall (DWORD dwUnitId)` | 0x21590 | Get unit HP percentage |
| `GetMercUnit` | `UnitAny* __fastcall ()` | 0x97CD0 | Get mercenary unit |

#### UI & Interface Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `PrintGameString` | `void __stdcall (wchar_t *wMessage, int nColor)` | 0x7D850 | Print message to game chat |
| `PrintPartyString` | `void __stdcall (wchar_t *wMessage, int nColor)` | 0x7D610 | Print message to party chat |
| `PrintGameString2` | `void __stdcall (char *szMessage)` | 0x7F780 | Print ASCII message |
| `DrawRectFrame` | `VOID __fastcall (DWORD Rect)` | 0xBE4C0 | Draw rectangle frame |
| `TakeScreenshot` | `void __fastcall ()` | 0x17EB0 | Take game screenshot |

#### Item & Inventory Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `GetItemName` | `BOOL __stdcall (UnitAny* pItem, wchar_t* wBuffer, DWORD dwSize)` | 0x914F0 | Get item name |
| `GetItemNameString` | `void __stdcall (UnitAny *pItem, wchar_t *wItemName, int nLen)` | 0x914F0 | Get item name string |
| `GetCursorItem` | `UnitAny* __fastcall ()` | 0x16020 | Get item under cursor |
| `LeftClickItem` | `VOID __stdcall (UnitAny* pPlayer, Inventory* pInventory, INT x, INT y, DWORD dwClickType, InventoryLayout* pLayout, DWORD Location)` | 0x96AA0 | Left-click on item |

#### Trade & NPC Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `AcceptTrade` | `VOID __fastcall ()` | 0x59600 | Accept trade |
| `CancelTrade` | `VOID __fastcall ()` | 0x8CB90 | Cancel trade |
| `CloseNPCInteract` | `VOID __fastcall ()` | 0x48350 | Close NPC interaction |
| `CloseInteract` | `VOID __fastcall ()` | 0x43870 | Close interaction |
| `GetCurrentInteractingNPC` | `UnitAny* __fastcall ()` | 0x7C5C0 | Get current NPC |

#### Automap Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `GetAutomapSize` | `DWORD __stdcall ()` | 0x5F970 | Get automap size |
| `NewAutomapCell` | `AutomapCell* __fastcall ()` | 0x5F6B0 | Create new automap cell |
| `AddAutomapCell` | `void __fastcall (AutomapCell *aCell, AutomapCell **node)` | 0x61320 | Add automap cell |
| `RevealAutomapRoom` | `void __stdcall (Room1 *pRoom1, DWORD dwClipFlag, AutomapLayer *aLayer)` | 0x62580 | Reveal automap room |
| `InitAutomapLayer_I` | `AutomapLayer* __fastcall (DWORD nLayerNo)` | 0x62710 | Initialize automap layer |

#### Network & Communication Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `RecvCommand07` | `void __fastcall (BYTE *cmdbuf)` | 0xAC3D0 | Receive network command 07 |
| `RecvCommand08` | `void __fastcall (BYTE *cmdbuf)` | 0xAC440 | Receive network command 08 |
| `ChatBoxHandler` | `DWORD __stdcall (MSG* pMsg)` | 0x70C40 | Handle chat box messages |

### D2COMMON Functions

#### Unit & Game State Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `GetUnitStat` | `DWORD __stdcall (UnitAny* pUnit, DWORD dwStat, DWORD dwStat2)` | -10973 | Get unit stat value |
| `GetUnitState` | `INT __stdcall (LPUNITANY Unit, DWORD State)` | -10494 | Get unit state |
| `GetRoomFromUnit` | `Room1* __stdcall (UnitAny * ptUnit)` | -10331 | Get room from unit |

#### Level & Area Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `GetLevel` | `Level * __fastcall (ActMisc *pMisc, DWORD dwLevelNo)` | -10207 | Get level information |
| `GetLevelTxt` | `LevelTxt * __stdcall (DWORD levelno)` | -10014 | Get level text data |
| `InitLevel` | `void __stdcall (Level *pLevel)` | -10322 | Initialize level |
| `AddRoomData` | `void __stdcall (Act * ptAct, int LevelId, int Xpos, int Ypos, Room1 * pRoom)` | -10401 | Add room data |
| `RemoveRoomData` | `void __stdcall (Act * ptAct, int LevelId, int Xpos, int Ypos, Room1 * pRoom)` | -11099 | Remove room data |

#### Data & Text Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `GetMonsterTxt` | `MonsterTxt * __fastcall (DWORD monno)` | 0x1230 | Get monster text data |
| `GetItemText` | `ItemTxt* __stdcall (DWORD itemno)` | -10695 | Get item text data |
| `GetObjectTxt` | `ObjectTxt * __stdcall (DWORD objno)` | -10688 | Get object text data |

#### Coordinate & Collision Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `AbsScreenToMap` | `void __stdcall (long *pX, long *pY)` | -10474 | Convert screen to map coordinates |
| `MapToAbsScreen` | `void __stdcall (LONG * X, LONG * Y)` | -11087 | Convert map to screen coordinates |
| `CheckCollision` | `DWORD __stdcall (LPROOM1 pRoom, DWORD X, DWORD Y, DWORD dwBitMask)` | -10482 | Check collision at position |

### D2GFX Functions

#### Graphics & Drawing Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `GetHwnd` | `HWND __stdcall ()` | -10048 | Get game window handle |
| `DrawLine` | `void __stdcall (int X1, int Y1, int X2, int Y2, DWORD dwColor, DWORD dwUnk)` | -10010 | Draw line |
| `DrawRectangle` | `VOID __stdcall (INT x1, INT y1, INT x2, INT y2, DWORD color, DWORD trans)` | -10014 | Draw rectangle |

### D2WIN Functions

#### Text & Font Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `DrawText` | `void __fastcall (wchar_t *wStr, int xPos, int yPos, DWORD dwColor, DWORD dwUnk)` | -10150 | Draw text |
| `GetTextSize` | `DWORD __fastcall (wchar_t *wStr, DWORD* dwWidth, DWORD* dwFileNo)` | -10177 | Get text size |
| `SetFont` | `DWORD __fastcall (DWORD dwSize)` | -10184 | Set font |
| `SetTextSize` | `DWORD __fastcall (DWORD dwSize)` | -10184 | Set text size |
| `GetTextWidthFileNo` | `DWORD __fastcall (WCHAR * wStr, DWORD* dwWidth, DWORD* dwFileNo)` | -10177 | Get text width |

### D2NET Functions

#### Network Communication Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `SendPacket` | `void __stdcall (DWORD aLen, DWORD arg1, BYTE* aPacket)` | -10024 | Send network packet |
| `ReceivePacket` | `void __stdcall (BYTE *aPacket, DWORD aLen)` | 0x6BD0 | Receive network packet |
| `ReceivePacket_I` | `void __stdcall (BYTE *aPacket, DWORD aLen)` | -10033 | Receive network packet (internal) |

### D2LANG Functions

#### Localization Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `GetLocaleText` | `wchar_t* __fastcall (WORD nLocaleTxtNo)` | -10003 | Get localized text |

### BNCLIENT Functions

#### Battle.net Functions

| Function | Signature | Offset | Description |
|----------|-----------|--------|-------------|
| `SendBNMessage` | `void __fastcall (LPSTR lpMessage)` | 0xC400 | Send Battle.net message |

## Variable Pointers

### D2CLIENT Variables

#### Player & Game State Variables

| Variable | Type | Offset | Description |
|----------|------|--------|-------------|
| `PlayerUnit` | `UnitAny *` | 0x11BBFC | Pointer to player unit |
| `PlayerUnitList` | `RosterUnit *` | 0x11BC14 | Player unit list |
| `PlayerArea` | `int` | 0x11C34C | Current player area |
| `GameInfo` | `GameStructInfo *` | 0x11B980 | Game information structure |

#### UI & Interface Variables

| Variable | Type | Offset | Description |
|----------|------|--------|-------------|
| `MouseX` | `DWORD` | 0x11B828 | Mouse X coordinate |
| `MouseY` | `DWORD` | 0x11B824 | Mouse Y coordinate |
| `MouseOffsetX` | `int` | 0x119960 | Mouse X offset |
| `MouseOffsetY` | `int` | 0x11995C | Mouse Y offset |
| `ScreenSizeX` | `DWORD` | 0xDBC48 | Screen width |
| `ScreenSizeY` | `DWORD` | 0xDBC4C | Screen height |

#### Game State Variables

| Variable | Type | Offset | Description |
|----------|------|--------|-------------|
| `Ping` | `DWORD` | 0x119804 | Network ping |
| `FPS` | `DWORD` | 0x11C2AC | Frames per second |
| `Skip` | `DWORD` | 0x119810 | Frame skip counter |
| `MapId` | `DWORD` | 0x11C3BC | Current map ID |

#### Inventory & Items Variables

| Variable | Type | Offset | Description |
|----------|------|--------|-------------|
| `SelectedInvItem` | `UnitAny*` | 0x11BC38 | Selected inventory item |
| `bWeapSwitch` | `DWORD` | 0x11BC94 | Weapon switch state |

#### Automap Variables

| Variable | Type | Offset | Description |
|----------|------|--------|-------------|
| `FirstAutomapLayer` | `AutomapLayer *` | 0x11C1C0 | First automap layer |
| `AutomapLayer` | `AutomapLayer *` | 0x11C1C4 | Current automap layer |
| `AutomapOn` | `DWORD` | 0xFADA8 | Automap enabled state |
| `AutomapMode` | `int` | 0xF16B0 | Automap mode |
| `AutomapYPosition` | `int` | 0x11C21C | Automap Y position |

#### UI State Variables

| Variable | Type | Offset | Description |
|----------|------|--------|-------------|
| `Offset` | `POINT` | 0x11C1F8 | Screen offset |
| `Divisor` | `int` | 0xF16B0 | Screen divisor |
| `WaypointTab` | `DWORD` | 0xFCDD6 | Waypoint tab state |
| `QuestTab` | `DWORD` | 0x123395 | Quest tab state |

#### Visual Effects Variables

| Variable | Type | Offset | Description |
|----------|------|--------|-------------|
| `xShake` | `int` | 0x11BF00 | Screen shake X |
| `yShake` | `int` | 0x10B9DC | Screen shake Y |

### D2WIN Variables

#### UI Control Variables

| Variable | Type | Offset | Description |
|----------|------|--------|-------------|
| `FirstControl` | `Control*` | 0x214A0 | First UI control |

## Assembly Pointers

### D2MULTI Assembly Pointers

| Pointer | Offset | Description |
|---------|--------|-------------|
| `JoinGame_I` | 0xCBD0 | Join game function (internal) |
| `JoinGame_II` | 0x11DA0 | Join game function (external) |
| `WaitBox` | 0xAA60 | Wait dialog box |

### D2CLIENT Assembly Pointers

| Pointer | Offset | Description |
|---------|--------|-------------|
| `GetUnitFromId_I` | 0x10A608 | Get unit by ID (internal) |
| `GetUnitFromId_II` | 0xA4E20 | Get unit by ID (external) |
| `GetUnitName_I` | 0xA5D90 | Get unit name (internal) |

## Macro Definitions

### Convenience Macros

The file defines several convenience macros for common operations:

```cpp
// Player unit access
#define D2CLIENT_PlayerUnit *p_D2CLIENT_PlayerUnit
#define pMe (*p_D2CLIENT_PlayerUnit)

// Mouse coordinates
#define MouseX (*p_D2CLIENT_MouseX)
#define MouseY (*p_D2CLIENT_MouseY)

// Unit operations
#define GetUnitStat(Unit, Stat) (D2COMMON_GetUnitStat(Unit, Stat, 0))
#define GetUnitState(Unit, State) (D2COMMON_GetUnitState(Unit, State))
#define GetUnit(ID, Type) (GetUnitSTUB(ID, Type))
#define GetUnitName(X) (wchar_t*)GetUnitNameSTUB((DWORD)X)

// Game state
#define Ping (*p_D2CLIENT_Ping)
#define Skip (*p_D2CLIENT_Skip)
#define FPS (*p_D2CLIENT_FPS)
#define AutoMapLayer (*p_D2CLIENT_AutomapLayer)

// UI operations
#define GetUIVar(UI) (GetUIVarSTUB(UI))
```

## Usage Examples

### Basic Player Information

```cpp
// Get player unit
UnitAny* player = D2CLIENT_GetPlayerUnit();

// Get player position
int playerX = D2CLIENT_GetUnitX(player);
int playerY = D2CLIENT_GetUnitY(player);

// Get player stats
DWORD strength = D2COMMON_GetUnitStat(player, STAT_STRENGTH, 0);
DWORD vitality = D2COMMON_GetUnitStat(player, STAT_VITALITY, 0);
```

### Mouse and Screen Operations

```cpp
// Get mouse position
DWORD mouseX = MouseX;
DWORD mouseY = MouseY;

// Get screen size
DWORD screenWidth = *p_D2CLIENT_ScreenSizeX;
DWORD screenHeight = *p_D2CLIENT_ScreenSizeY;
```

### Network Communication

```cpp
// Send packet
BYTE packet[] = {0x01, 0x02, 0x03};
D2NET_SendPacket(sizeof(packet), 0, packet);

// Receive packet (would be called by game)
BYTE recvBuffer[1024];
D2NET_ReceivePacket(recvBuffer, sizeof(recvBuffer));
```

### UI and Text Operations

```cpp
// Print message to game chat
D2CLIENT_PrintGameString(L"Hello World!", 0); // 0 = white color

// Draw text on screen
D2WIN_DrawText(L"Status: Active", 100, 100, 0xFFFFFFFF, 0);

// Set font size
D2WIN_SetFont(6); // Size 6 font
```

### Item Operations

```cpp
// Get item under cursor
UnitAny* cursorItem = D2CLIENT_GetCursorItem();

// Get item name
wchar_t itemName[256];
D2CLIENT_GetItemName(cursorItem, itemName, sizeof(itemName));

// Left-click on item
D2CLIENT_LeftClickItem(player, inventory, x, y, CLICK_TYPE_LEFT, layout, location);
```

## Version Information

- **Target Version**: Diablo 2 v1.13c (Resurrected)
- **Last Updated**: All offsets marked as "Updated 1.13c"
- **Compatibility**: Specific to Diablo 2 v1.13c client

## Notes

1. **Negative Offsets**: Some D2COMMON, D2GFX, D2WIN, and D2NET functions use negative offsets, indicating they're imported from external DLLs.

2. **Calling Conventions**: Functions use various calling conventions:
   - `__stdcall` - Standard calling convention
   - `__fastcall` - Fast calling convention (first two parameters in registers)
   - `__cdecl` - C calling convention (caller cleans stack)

3. **Thread Safety**: Most functions are not thread-safe and should only be called from the main game thread.

4. **Memory Management**: Pointers are valid only during game execution. Do not store them across game sessions.

5. **Version Dependency**: These offsets are specific to Diablo 2 v1.13c. Different versions will have different offsets.

This reference provides a comprehensive overview of the Diablo 2 function and variable pointers used for reverse engineering and mod development.
