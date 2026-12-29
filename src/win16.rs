//! What 16-bit Windows offers to programs: names behind the ordinals, and how its functions are
//! called. The names, ordinals and sizes are read from the name and entry tables of Windows 3.1
//! itself (`scripts/win16_table.py`), because programs refer to functions by number only.

/// `MODULE`, then `ORDINAL NAME BYTES`: how many bytes of parameters the function takes from the
/// stack, or `-` if it leaves that to the caller or it is not known.
const TABLE: &str = include_str!("win16.txt");

fn module(name: &str) -> Option<&'static str> {
    let at = TABLE.split("\nMODULE ").skip(1).find(|m| m.lines().next().is_some_and(|n| n.eq_ignore_ascii_case(name)))?;
    at.split_once('\n').map(|m| m.1)
}

fn entries(name: &str) -> impl Iterator<Item = (u16, &'static str, Option<u16>)> {
    module(name).unwrap_or("").lines().filter_map(|l| {
        let mut w = l.split(' ');
        Some((w.next()?.parse().ok()?, w.next()?, w.next()?.parse().ok()))
    })
}

/// The function behind an ordinal.
pub fn name(module: &str, ordinal: u16) -> Option<&'static str> {
    entries(module).find(|e| e.0 == ordinal).map(|e| known(e.1).map_or(e.1, |k| k.0))
}

/// How many bytes of parameters the function removes from the stack.
pub fn parameter_bytes(module: &str, name: &str) -> Option<u16> {
    if let Some((_, s)) = known(name) {
        return Some(if s.contains('.') { 0 } else { bytes(s) });
    }
    entries(module).find(|e| e.1.eq_ignore_ascii_case(name))?.2
}

/// Ordinals that stand for a number instead of a place in memory.
pub fn constant(module: &str, name: &str) -> Option<u64> {
    match (module, name) {
        ("KERNEL", "__AHSHIFT") => Some(3),
        ("KERNEL", "__AHINCR") => Some(8),
        _ => None,
    }
}

/// Is this a value that the loader provides, not a function?
pub fn is_value(module: &str, name: &str) -> bool {
    module == "KERNEL" && (name.starts_with("__") && !name.contains("LSTR"))
}

/// `Name:RESULT(PARAMETERS)` in the order of the Windows documentation, with v void, w WORD or a
/// handle, i int, l LONG or DWORD, s far pointer to text, p any other far pointer, `.` variadic.
const PROTOTYPES: &str = "
FatalExit:v(i) GetVersion:l(v) LocalInit:w(www) LocalAlloc:w(ww) LocalReAlloc:w(www) LocalFree:w(w) LocalLock:w(w) LocalUnlock:w(w) LocalSize:w(w) LocalHandle:w(w) LocalFlags:w(w) LocalCompact:w(w)
GlobalAlloc:w(wl) GlobalReAlloc:w(wlw) GlobalFree:w(w) GlobalLock:p(w) GlobalUnlock:w(w) GlobalSize:l(w) GlobalHandle:l(w) GlobalFlags:w(w) GlobalCompact:l(l) LockSegment:w(w) UnlockSegment:w(w)
WaitEvent:w(w) MakeProcInstance:p(pw) FreeProcInstance:v(p) GetInstanceData:i(www) Catch:i(p) Throw:v(pi) GetProfileInt:w(ssi) GetProfileString:i(ssspi) WriteProfileString:w(sss)
FindResource:w(wss) LoadResource:w(ww) LockResource:p(w) FreeResource:w(w) AccessResource:i(ww) SizeofResource:l(ww) AllocResource:w(wwl) SetResourceHandler:p(wsp) InitAtomTable:w(w) FindAtom:w(s) AddAtom:w(s) DeleteAtom:w(w) GetAtomName:w(wpi) GetAtomHandle:w(w)
OpenFile:i(spw) OpenPathName:i(si) _lclose:i(w) _lread:w(wpw) _lcreat:i(si) _llseek:l(wli) _lopen:i(si) _lwrite:w(wpw) lstrcpy:p(ps) lstrcat:p(ps) lstrlen:i(s) InitTask:l(v) GetTempDrive:w(w) GetCodeHandle:l(p) DefineHandleTable:w(w) LoadLibrary:w(s) FreeLibrary:v(w) GetTempFileName:i(wswp) _hread:l(wpl) _hwrite:l(wpl)
GetModuleHandle:w(s) GetModuleUsage:i(w) GetModuleFileName:i(wpi) GetProcAddress:p(ws) GetCurrentPDB:w(v) GetCurrentTask:w(v) OutputDebugString:v(s) SwapRecording:v(w) GetPrivateProfileInt:w(ssis) GetPrivateProfileString:i(ssspis) WritePrivateProfileString:w(ssss) GetDosEnvironment:p(v) GetWinFlags:l(v) GetWindowsDirectory:w(pw) GetSystemDirectory:w(pw) GetDriveType:w(i) FatalAppExit:v(ws) SetHandleCount:w(w) GetFreeSpace:l(w) SetErrorMode:w(w) WinExec:w(sw) LoadModule:w(sp) GetNumTasks:w(v) IsTask:w(w) IsDBCSLeadByte:w(w) Yield:v(v) DOS3Call:v(v) AllocSelector:w(w) FreeSelector:w(w) PrestoChangoSelector:w(ww) SetSwapAreaSize:l(w) IsBadReadPtr:w(pw) IsBadWritePtr:w(pw) IsBadCodePtr:w(p) IsBadStringPtr:w(pw) IsBadHugeReadPtr:w(pl) IsBadHugeWritePtr:w(pl) hmemcpy:v(ppl) lstrcpyn:p(psi) GlobalDosAlloc:l(l) GlobalDosFree:w(w) LimitEmsPages:v(l) DebugBreak:v(v)
MessageBox:i(wssw) ExitWindows:w(lw) PostQuitMessage:v(w) SwitchToThisWindow:v(ww) SetTimer:w(wwwp) KillTimer:w(ww) GetTickCount:l(v) GetCurrentTime:l(v) SetCapture:w(w) ReleaseCapture:v(v) SetFocus:w(w) GetFocus:w(v) RemoveProp:w(ws) GetProp:w(ws) SetProp:w(wsw) EnumProps:i(wp) ClientToScreen:v(wp) ScreenToClient:v(wp) WindowFromPoint:w(l) IsIconic:w(w) GetWindowRect:v(wp) GetClientRect:v(wp) EnableWindow:w(ww) IsWindowEnabled:w(w) GetWindowText:i(wpi) SetWindowText:v(ws) GetWindowTextLength:i(w) BeginPaint:w(wp) EndPaint:v(wp) CreateWindow:w(sslwwwwwwwp) CreateWindowEx:w(lsslwwwwwwwp) ShowWindow:w(ww) CloseWindow:v(w) OpenIcon:w(w) BringWindowToTop:v(w) GetParent:w(w) IsWindow:w(w) IsChild:w(ww) IsWindowVisible:w(w) FindWindow:w(ss) DestroyWindow:w(w) EnumWindows:w(pl) EnumChildWindows:w(wpl) MoveWindow:v(wwwwww) RegisterClass:w(p) GetClassName:i(wpi) SetActiveWindow:w(w) GetActiveWindow:w(v) ScrollWindow:v(wwwpp) SetScrollPos:i(wwww) GetScrollPos:i(ww) SetScrollRange:v(wwwww) GetScrollRange:v(wwpp) GetDC:w(w) GetWindowDC:w(w) ReleaseDC:i(ww) SetCursor:w(w) SetCursorPos:v(ww) ShowCursor:i(w) SetRect:v(pwwww) SetRectEmpty:v(p) CopyRect:v(pp) IsRectEmpty:w(p) PtInRect:w(pl) OffsetRect:v(pww) InflateRect:v(pww) IntersectRect:w(ppp) UnionRect:w(ppp) FillRect:i(wpw) InvertRect:v(wp) FrameRect:i(wpw) DrawIcon:w(wwww) DrawText:i(wsipw) DialogBox:i(wswp) CreateDialog:w(wswp) IsDialogMessage:w(wp) GetDlgItem:w(ww) SetDlgItemText:v(wws) GetDlgItemText:i(wwpi) SetDlgItemInt:v(wwww) GetDlgItemInt:w(wwpw) CheckRadioButton:v(wwww) CheckDlgButton:v(www) IsDlgButtonChecked:w(ww) DlgDirSelect:w(wpw) DlgDirList:i(wpwww) SendDlgItemMessage:l(wwwwl) AdjustWindowRect:v(plw) MapDialogRect:v(wp) MessageBeep:v(w) FlashWindow:w(ww) GetKeyState:i(w) DefWindowProc:l(wwwl) GetMessage:w(pwww) PeekMessage:w(pwwww) PostMessage:w(wwwl) SendMessage:l(wwwl) WaitMessage:v(v) TranslateMessage:w(p) DispatchMessage:l(p) ReplyMessage:v(l) PostAppMessage:w(wwwl) RegisterWindowMessage:w(s) GetMessagePos:l(v) GetMessageTime:l(v) SetWindowsHook:p(wp) CallWindowProc:l(pwwwl) CallMsgFilter:w(pw) UpdateWindow:v(w) InvalidateRect:v(wpw) InvalidateRgn:v(www) ValidateRect:v(wp) GetClassWord:w(ww) SetClassWord:w(www) GetClassLong:l(ww) SetClassLong:l(wwl) GetWindowWord:w(ww) SetWindowWord:w(www) GetWindowLong:l(ww) SetWindowLong:l(wwl) OpenClipboard:w(w) CloseClipboard:w(v) EmptyClipboard:w(v) GetClipboardOwner:w(v) SetClipboardData:w(ww) GetClipboardData:w(w) CountClipboardFormats:w(v) EnumClipboardFormats:w(w) RegisterClipboardFormat:w(s) GetClipboardFormatName:i(wpw) SetClipboardViewer:w(w) GetClipboardViewer:w(v) ChangeClipboardChain:w(ww) LoadMenu:w(ws) CreateMenu:w(v) DestroyMenu:w(w) ChangeMenu:w(wwsww) CheckMenuItem:w(www) EnableMenuItem:w(www) GetSystemMenu:w(ww) GetMenu:w(w) SetMenu:w(ww) GetSubMenu:w(ww) DrawMenuBar:v(w) GetMenuString:i(wwpww) HiliteMenuItem:w(wwww) CreateCaret:v(wwww) DestroyCaret:v(v) SetCaretPos:v(ww) HideCaret:v(w) ShowCaret:v(w) SetCaretBlinkTime:v(w) GetCaretBlinkTime:w(v) LoadCursor:w(ws) LoadIcon:w(ws) LoadBitmap:w(ws) LoadString:i(wwpi) LoadAccelerators:w(ws) TranslateAccelerator:i(wwp) GetSystemMetrics:i(w) GetSysColor:l(w) SetSysColors:v(wpp) GrayString:w(wwplwwwww) DrawFocusRect:v(wp) EndDialog:v(ww) GetTopWindow:w(w) GetNextWindow:w(ww) SetWindowPos:w(wwwwwww) SetParent:w(ww) UnhookWindowsHook:w(wp) GetWindowTask:w(w) EnumTaskWindows:w(wpl) GetNextDlgTabItem:w(www) GetNextDlgGroupItem:w(www) CallNextHookEx:l(wwwl) SetWindowsHookEx:w(wpww) UnhookWindowsHookEx:w(w) GetUpdateRect:w(wpw) GetUpdateRgn:i(www) ExcludeUpdateRgn:i(ww) wvsprintf:i(psp) wsprintf:i(ps.) GetWindow:w(ww) ShowOwnedPopups:v(ww) GetLastActivePopup:w(w) SwapMouseButton:w(w) GetDoubleClickTime:w(v) SetDoubleClickTime:v(w) GetAsyncKeyState:w(w) GetDesktopWindow:w(v) SystemParametersInfo:w(wwpw) GetCursorPos:v(p) GetCapture:w(v) ArrangeIconicWindows:w(w) BeginDeferWindowPos:w(w) DeferWindowPos:w(wwwwwwww) EndDeferWindowPos:w(w) GetMenuItemCount:w(w) GetMenuItemID:w(ww) GetMenuState:w(www) InsertMenu:w(wwwws) AppendMenu:w(wwws) RemoveMenu:w(www) DeleteMenu:w(www) ModifyMenu:w(wwwws) CreatePopupMenu:w(v) TrackPopupMenu:w(wwwwwwp) SetMenuItemBitmaps:w(wwwww) GetMenuCheckMarkDimensions:l(v) UnregisterClass:w(sw) GetClassInfo:w(wsp) GetDialogBaseUnits:l(v) CreateDialogParam:w(wswpl) DialogBoxParam:i(wswpl) DefDlgProc:l(wwwl) GetDlgCtrlID:w(w) DlgDirListComboBox:i(wpwww) DlgDirSelectComboBox:w(wpw) DefFrameProc:l(wwwwl) DefMDIChildProc:l(wwwl) TranslateMDISysAccel:w(wp) CreateWindowEx:w(lsslwwwwwwwp) DefHookProc:l(wwlp) MapWindowPoints:v(wwpw) RedrawWindow:w(wpww) ScrollWindowEx:i(wwwppwpw) IsZoomed:w(w) IsMenu:w(w) SetMessageQueue:w(w) GetInputState:w(v) GetQueueStatus:l(w) GetSysModalWindow:w(v) SetSysModalWindow:w(w) AnyPopup:w(v) LockWindowUpdate:w(w) GetDCEx:w(wwl) EnableScrollBar:w(www) ShowScrollBar:v(www) GetWindowPlacement:w(wp) SetWindowPlacement:w(wp) SubtractRect:w(ppp) EqualRect:w(pp) ExitWindowsExec:w(ss) ClipCursor:v(p) CopyIcon:w(ww) CopyCursor:w(ww) DestroyIcon:w(w) DestroyCursor:w(w) CreateIcon:w(wwwwwpp) CreateCursor:w(wwwwwpp) WinHelp:w(wswl) GetFreeSystemResources:w(w) AnsiUpper:p(p) AnsiLower:p(p) AnsiUpperBuff:w(pw) AnsiLowerBuff:w(pw) AnsiNext:s(s) AnsiPrev:s(ss) lstrcmp:i(ss) lstrcmpi:i(ss) IsCharAlpha:w(w) IsCharAlphaNumeric:w(w) IsCharUpper:w(w) IsCharLower:w(w) CreateDialogIndirect:w(wpwp) DialogBoxIndirect:i(wwwp) GetKeyboardState:v(p) SetKeyboardState:v(p)
SetBkColor:l(wl) SetBkMode:w(ww) SetMapMode:w(ww) SetROP2:w(ww) SetPolyFillMode:w(ww) SetStretchBltMode:w(ww) SetTextColor:l(wl) SetWindowOrg:l(www) SetWindowExt:l(www) SetViewportOrg:l(www) SetViewportExt:l(www) LineTo:w(www) MoveTo:l(www) ExcludeClipRect:i(wwwww) IntersectClipRect:i(wwwww) Arc:w(wwwwwwwww) Ellipse:w(wwwww) FloodFill:w(wwwl) Pie:w(wwwwwwwww) Rectangle:w(wwwww) RoundRect:w(wwwwwww) PatBlt:w(wwwwwl) SaveDC:i(w) SetPixel:l(wwwl) TextOut:w(wwwsw) BitBlt:w(wwwwwwwwl) StretchBlt:w(wwwwwwwwwwl) Polygon:w(wpw) Polyline:w(wpw) Escape:i(wwwpp) RestoreDC:w(ww) SelectClipRgn:i(ww) SelectObject:w(ww) CombineRgn:i(wwww) CreateBitmap:w(wwwwp) CreateBitmapIndirect:w(p) CreateBrushIndirect:w(p) CreateCompatibleBitmap:w(www) CreateCompatibleDC:w(w) CreateDC:w(sssp) CreateFont:w(wwwwwwwwwwwwws) CreateFontIndirect:w(p) CreateHatchBrush:w(wl) CreatePatternBrush:w(w) CreatePen:w(wwl) CreatePenIndirect:w(p) CreateRectRgn:w(wwww) CreateRectRgnIndirect:w(p) CreateSolidBrush:w(l) DeleteDC:w(w) DeleteObject:w(w) EnumFonts:i(wspp) EnumObjects:i(wwpp) GetBitmapBits:l(wlp) GetBkColor:l(w) GetBkMode:w(w) GetClipBox:i(wp) GetCurrentPosition:l(w) GetDeviceCaps:i(ww) GetMapMode:w(w) GetObject:i(wwp) GetPixel:l(www) GetStockObject:w(w) GetTextColor:l(w) GetTextExtent:l(wsw) GetTextFace:i(wwp) GetTextMetrics:w(wp) SetBitmapBits:l(wlp) AddFontResource:w(s) RemoveFontResource:w(s) DPtoLP:w(wpw) LPtoDP:w(wpw) CreateMetaFile:w(s) CloseMetaFile:w(w) DeleteMetaFile:w(w) GetMetaFile:w(s) PlayMetaFile:w(ww) CopyMetaFile:w(ws) SetTextAlign:w(ww) GetTextAlign:w(w) SetTextJustification:i(www) SetTextCharacterExtra:i(ww) ExtTextOut:w(wwwwpswp) CreatePalette:w(p) GetPaletteEntries:w(wwwp) SetPaletteEntries:w(wwwp) RealizeDefaultPalette:w(w) UpdateColors:i(w) AnimatePalette:v(wwwp) ResizePalette:w(ww) GetNearestPaletteIndex:w(wl) ExtFloodFill:w(wwwlw) GetSystemPaletteEntries:w(wwwp) CreateDIBitmap:w(wplppw) SetDIBits:i(wwwwppw) GetDIBits:i(wwwwppw) SetDIBitsToDevice:i(wwwwwwwwwppw) StretchDIBits:i(wwwwwwwwwppwl) CreateDIBPatternBrush:w(ww) StartDoc:i(wp) EndDoc:i(w) StartPage:i(w) EndPage:i(w) AbortDoc:i(w) SetAbortProc:i(wp) EnumFontFamilies:i(wspp) PolyPolygon:w(wppw) UnrealizeObject:w(w) CreateIC:w(sssp) GetNearestColor:l(wl) CreateDiscardableBitmap:w(www) PtVisible:w(www) RectVisible:w(wp) GetCharWidth:w(wwwp) SetBrushOrg:l(www)
GetOpenFileName:w(p) GetSaveFileName:w(p) GetFileTitle:i(spw) ChooseColor:w(p) FindText:w(p) ReplaceText:w(p) PrintDlg:w(p) CommDlgExtendedError:l(v) ChooseFont:w(p)
RegOpenKey:l(lsp) RegCreateKey:l(lsp) RegCloseKey:l(l) RegDeleteKey:l(ls) RegSetValue:l(lslsl) RegQueryValue:l(lspp) RegEnumKey:l(llpl) DragAcceptFiles:v(ww) DragQueryFile:w(wwpw) DragFinish:v(w) DragQueryPoint:w(wp) ShellExecute:w(wssssw) FindExecutable:w(ssp) ShellAbout:i(wssw) ExtractIcon:w(wsw)
sndPlaySound:w(sw) mciSendCommand:l(wwll) mciSendString:l(spww) mciGetErrorString:w(lpw) mciGetDeviceID:w(s) timeGetTime:l(v) waveOutGetNumDevs:w(v) midiOutGetNumDevs:w(v) auxGetNumDevs:w(v) mmioOpen:w(spl) mmioClose:w(ww) mmioRead:l(wpl) mmioWrite:l(wpl) mmioSeek:l(wlw) mmioDescend:w(wppw) mmioAscend:w(wpw)
AnsiToOem:i(sp) OemToAnsi:w(sp) AnsiToOemBuff:v(spw) OemToAnsiBuff:v(spw) VkKeyScan:w(w) MapVirtualKey:w(ww) GetKeyboardType:i(w) GetKeyNameText:i(lpw) ToAscii:i(wwppw)
LZOpenFile:i(spw) LZInit:i(w) LZSeek:l(wlw) LZRead:i(wpw) LZClose:v(w) LZCopy:l(ww) LZStart:i(v) LZDone:v(v) CopyLZFile:l(ww) GetExpandedName:i(sp) VerInstallFile:l(wssssssp) GetFileVersionInfoSize:l(sp) GetFileVersionInfo:w(sllp) VerQueryValue:w(pspp)
";

/// The usual spelling of a name, which the modules hold in capitals only, and its signature.
fn known(name: &str) -> Option<(&'static str, &'static str)> {
    PROTOTYPES.split_whitespace().filter_map(|e| e.split_once(':')).find(|e| {
        // C functions have an underscore in front.
        e.0.eq_ignore_ascii_case(name) || e.1.contains('.') && name.strip_prefix('_').is_some_and(|n| e.0.eq_ignore_ascii_case(n))
    })
}

fn parameters(signature: &str) -> impl DoubleEndedIterator<Item = char> + '_ {
    signature[2..signature.len() - 1].chars().filter(|c| !matches!(c, 'v' | '.'))
}

fn bytes(signature: &str) -> u16 {
    parameters(signature).map(|c| if matches!(c, 'w' | 'i') { 2 } else { 4 }).sum()
}

/// Does the function take its parameters from the last to the first? That is Pascal's convention,
/// which Windows uses for everything but functions with variable arguments.
pub fn is_reversed(name: &str) -> bool {
    known(name).is_some_and(|k| !k.1.contains('.'))
}

/// A declaration in the decompiler's C dialect, with the parameters as they lie on the stack.
pub fn prototype(name: &str, addr: u64) -> Option<String> {
    let (_, s) = known(name)?;
    // A far pointer is a number for the decompiler, whose pointers have 16 bits.
    let ctype = |c: char| match c {
        'v' => "void",
        'i' => "int2",
        'w' => "uint2",
        _ => "uint4",
    };
    let mut p: Vec<&str> = parameters(s).map(ctype).collect();
    let variadic = s.contains('.');
    if !variadic {
        p.reverse();
    }
    let mut p: Vec<String> = p.iter().enumerate().map(|(i, t)| format!("{t} a{i}")).collect();
    if variadic {
        p.push("...".into());
    }
    if p.is_empty() {
        p.push("void".into());
    }
    Some(format!("extern {} __stdcall16far fn_{addr:x}({});", ctype(s.chars().next()?), p.join(",")))
}

/// Result and parameter types in C99 terms, in the documented order.
pub fn signature(name: &str) -> Option<(String, Vec<String>)> {
    let (_, s) = known(name)?;
    let c99 = |c: char| {
        match c {
            'v' => "void",
            'i' => "int16_t",
            'w' => "uint16_t",
            'l' => "uint32_t",
            's' => "char far *",
            _ => "void far *",
        }
        .to_string()
    };
    let mut p: Vec<String> = parameters(s).map(c99).collect();
    if s.contains('.') {
        p.push("...".into());
    }
    Some((c99(s.chars().next()?), p))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sizes in the table come from the code of Windows, the signatures do not.
    #[test]
    fn signatures_take_as_many_bytes_as_the_code_does() {
        // These rearrange the stack before they go on in another function, whose return says nothing about them.
        const PASS_ON: &[&str] = &[
            "Throw", "IsIconic", "BeginPaint", "CreateWindow", "GetMessage", "PeekMessage", "InvalidateRect", "InvalidateRgn", "ValidateRect",
            "SetClassWord", "SetWindowWord", "GetSystemMetrics", "GetSysColor", "CallNextHookEx", "UnhookWindowsHookEx", "SwapMouseButton",
            "PostQuitMessage", "SetDoubleClickTime", "GetCursorPos", "IsZoomed",
        ];
        let mut checked = 0;
        let mut wrong = Vec::new();
        for e in PROTOTYPES.split_whitespace() {
            let (name, s) = e.split_once(':').expect(e);
            assert!(s.as_bytes()[1] == b'(' && s.ends_with(')') && s.chars().all(|c| "vwilsp.()".contains(c)), "{e}");
            let expected = if s.contains('.') { 0 } else { bytes(s) };
            let same = |n: &str| n.eq_ignore_ascii_case(name) || s.contains('.') && n[1..].eq_ignore_ascii_case(name);
            let real: Vec<Option<u16>> =
                TABLE.split("\nMODULE ").skip(1).filter_map(|m| entries(m.lines().next()?).find(|e| same(e.1))).map(|e| e.2).collect();
            match real.iter().flatten().next() {
                _ if real.is_empty() => wrong.push(format!("{name}: in no module")),
                None => {}
                _ if PASS_ON.contains(&name) => {}
                Some(_) if real.contains(&Some(expected)) => checked += 1,
                Some(n) => wrong.push(format!("{name}: takes {n} bytes, not {expected}")),
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        assert!(checked > 400, "{checked}");
    }

    #[test]
    fn names_and_declarations() {
        assert_eq!(name("USER", 1), Some("MessageBox"));
        assert_eq!(name("KERNEL", 91), Some("InitTask"));
        assert_eq!(name("USER", 9999), None);
        assert_eq!(parameter_bytes("USER", "MessageBox"), Some(12));
        assert_eq!(prototype("SetWindowText", 0x10).unwrap(), "extern void __stdcall16far fn_10(uint4 a0,uint2 a1);");
        assert_eq!(prototype("wsprintf", 0x10).unwrap(), "extern int2 __stdcall16far fn_10(uint4 a0,uint4 a1,...);");
        assert_eq!(signature("SetWindowText").unwrap(), ("void".into(), vec!["uint16_t".into(), "char far *".into()]));
    }
}
