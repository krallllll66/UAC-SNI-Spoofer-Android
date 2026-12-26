#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>
#include <wrl/client.h>

#include <string>
#include <vector>

namespace {

const wchar_t kApp[] = L"UacSniSpoofer.exe";
const wchar_t kGuard[] = L"uac-guard.exe";

// The app's own exit takes up to 25 s when an engine hangs.
const DWORD kExitMs = 30000;
const wchar_t* const kLast[] = {L"uac-guard.exe", L"uac-tunnel.exe", L"wintun.dll"};
const DWORD kLastMs = 40000;

struct Running {
    HANDLE process;
    DWORD id;
    std::wstring name;
};

void Log(MSIHANDLE session, const std::wstring& text) {
    MSIHANDLE record = MsiCreateRecord(1);
    MsiRecordSetStringW(record, 0, (L"UAC: " + text).c_str());
    MsiProcessMessage(session, INSTALLMESSAGE_INFO, record);
    MsiCloseHandle(record);
}

std::wstring LongPath(const std::wstring& path) {
    DWORD size = GetLongPathNameW(path.c_str(), nullptr, 0);
    if (size == 0) return path;
    std::wstring result(size, L'\0');
    result.resize(GetLongPathNameW(path.c_str(), &result[0], size));
    return result;
}

std::wstring Property(MSIHANDLE session, const wchar_t* name) {
    wchar_t none[1] = L"";
    DWORD size = 0;
    if (MsiGetPropertyW(session, name, none, &size) != ERROR_MORE_DATA) return L"";
    std::wstring value(++size, L'\0');
    if (MsiGetPropertyW(session, name, &value[0], &size) != ERROR_SUCCESS) return L"";
    value.resize(size);
    return value;
}

bool Ours(const wchar_t* name) {
    return lstrcmpiW(name, kApp) == 0 || CompareStringOrdinal(name, 4, L"uac-", 4, TRUE) == CSTR_EQUAL;
}

std::vector<Running> Find(const std::wstring& folder, const wchar_t* only = nullptr) {
    std::vector<Running> found;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return found;
    PROCESSENTRY32W entry = {sizeof(entry)};
    for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
        if (lstrlenW(entry.szExeFile) < 4 || !Ours(entry.szExeFile) || (only && lstrcmpiW(entry.szExeFile, only) != 0)) continue;
        HANDLE process = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE, FALSE, entry.th32ProcessID);
        if (!process) continue;
        std::wstring path(32768, L'\0');
        DWORD size = static_cast<DWORD>(path.size());
        path.resize(QueryFullProcessImageNameW(process, 0, &path[0], &size) ? size : 0);
        path = LongPath(path);
        const int length = static_cast<int>(folder.size());
        if (path.size() > folder.size() &&
            CompareStringOrdinal(path.c_str(), length, folder.c_str(), length, TRUE) == CSTR_EQUAL) {
            found.push_back({process, entry.th32ProcessID, entry.szExeFile});
        } else {
            CloseHandle(process);
        }
    }
    CloseHandle(snapshot);
    return found;
}

// Waits for all of them together. False when time ran out.
bool WaitFor(const std::vector<Running>& programs, DWORD milliseconds) {
    const ULONGLONG end = GetTickCount64() + milliseconds;
    for (const Running& program : programs) {
        const ULONGLONG now = GetTickCount64();
        if (WaitForSingleObject(program.process, now < end ? static_cast<DWORD>(end - now) : 0) != WAIT_OBJECT_0) return false;
    }
    return true;
}

void Close(std::vector<Running>& programs) {
    for (Running& program : programs) CloseHandle(program.process);
    programs.clear();
}

void AskToExit(const std::vector<Running>& programs) {
    HWND window = nullptr;
    while ((window = FindWindowExW(nullptr, window, L"UacSniSpooferTray", nullptr)) != nullptr) {
        DWORD owner = 0;
        GetWindowThreadProcessId(window, &owner);
        for (const Running& program : programs) {
            if (program.id == owner) PostMessageW(window, WM_CLOSE, 0, 0);
        }
    }
}

std::wstring FileInUse(const std::wstring& folder) {
    for (const wchar_t* name : kLast) {
        HANDLE file = CreateFileW((folder + L"app\\resources\\" + name).c_str(), FILE_WRITE_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        else if (GetLastError() == ERROR_SHARING_VIOLATION) return name;
    }
    return L"";
}

bool WaitUntilFree(const std::wstring& folder, DWORD milliseconds) {
    const ULONGLONG end = GetTickCount64() + milliseconds;
    while (!FileInUse(folder).empty()) {
        if (GetTickCount64() >= end) return false;
        Sleep(200);
    }
    return true;
}

std::wstring DesktopLink() {
    PWSTR desktop = nullptr;
    std::wstring path;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &desktop))) path = std::wstring(desktop) + L"\\UAC SNI Spoofer.lnk";
    CoTaskMemFree(desktop);
    return path;
}

struct Com {
    const HRESULT state = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    ~Com() { if (SUCCEEDED(state)) CoUninitialize(); }
};

}  // namespace

extern "C" __declspec(dllexport) UINT __stdcall CloseApp(MSIHANDLE session) {
    const std::wstring folder = LongPath(Property(session, L"INSTALLDIR"));
    // "C:\" and the like can only be a mistake.
    if (folder.size() < 4 || folder.back() != L'\\') return ERROR_SUCCESS;

    std::vector<Running> programs = Find(folder, kApp);
    if (!programs.empty()) {
        Log(session, L"the app is running, asking it to exit");
        AskToExit(programs);
        if (!WaitFor(programs, kExitMs)) {
            Log(session, L"the app did not exit in time and is ended");
            for (const Running& program : programs) TerminateProcess(program.process, 1);
            WaitFor(programs, 2000);
        }
        Close(programs);
    }

    if (!FileInUse(folder).empty()) {
        Log(session, L"waiting for " + FileInUse(folder));
        WaitUntilFree(folder, kLastMs);
    }

    programs = Find(folder);
    for (const Running& program : programs) {
        if (lstrcmpiW(program.name.c_str(), kGuard) == 0) continue;
        Log(session, program.name + L" was left over and is ended");
        TerminateProcess(program.process, 1);
        WaitForSingleObject(program.process, 2000);
    }
    Close(programs);

    if (!WaitUntilFree(folder, 2000)) {
        Log(session, FileInUse(folder) + L" is still in use, the installation stops");
        MSIHANDLE record = MsiCreateRecord(0);
        MsiRecordSetStringW(record, 0,
            L"برنامه هنوز کامل بسته نشده است. یک دقیقه صبر کنید و دوباره امتحان کنید. "
            L"اگر باز هم نشد، ویندوز را یک بار ری‌استارت کنید.\n\n"
            L"UAC SNI Spoofer is still closing. Wait a minute and try again. If that does not help, restart Windows.");
        MsiProcessMessage(session, static_cast<INSTALLMESSAGE>(INSTALLMESSAGE_ERROR | MB_OK | MB_ICONERROR), record);
        MsiCloseHandle(record);
        return ERROR_INSTALL_FAILURE;
    }
    Log(session, L"the app is closed");
    return ERROR_SUCCESS;
}
extern "C" __declspec(dllexport) UINT __stdcall AddDesktopLink(MSIHANDLE session) {
    const std::wstring folder = Property(session, L"INSTALLDIR");
    const std::wstring path = DesktopLink();
    const Com com;
    Microsoft::WRL::ComPtr<IShellLinkW> link;
    Microsoft::WRL::ComPtr<IPersistFile> file;
    HRESULT result = path.empty() ? E_FAIL : CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link));
    if (SUCCEEDED(result)) result = link->SetPath((folder + kApp).c_str());
    if (SUCCEEDED(result)) result = link->SetWorkingDirectory(folder.c_str());
    if (SUCCEEDED(result)) result = link.As(&file);
    if (SUCCEEDED(result)) result = file->Save(path.c_str(), TRUE);
    if (SUCCEEDED(result)) SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW, path.c_str(), nullptr);
    else Log(session, L"the desktop icon could not be made, error " + std::to_wstring(result));
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall RemoveDesktopLink(MSIHANDLE session) {
    const std::wstring folder = LongPath(Property(session, L"INSTALLDIR"));
    const std::wstring path = DesktopLink();
    const Com com;
    Microsoft::WRL::ComPtr<IShellLinkW> link;
    Microsoft::WRL::ComPtr<IPersistFile> file;
    wchar_t target[MAX_PATH] = L"";
    if (path.empty() || GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return ERROR_SUCCESS;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link))) || FAILED(link.As(&file)) ||
        FAILED(file->Load(path.c_str(), STGM_READ)) || FAILED(link->GetPath(target, MAX_PATH, nullptr, SLGP_RAWPATH))) {
        Log(session, L"the desktop icon could not be read and stays");
        return ERROR_SUCCESS;
    }
    // An icon of the same name may belong to a portable copy.
    if (lstrcmpiW(LongPath(target).c_str(), (folder + kApp).c_str()) != 0) return ERROR_SUCCESS;
    if (DeleteFileW(path.c_str())) SHChangeNotify(SHCNE_DELETE, SHCNF_PATHW, path.c_str(), nullptr);
    else Log(session, L"the desktop icon could not be deleted, error " + std::to_wstring(GetLastError()));
    return ERROR_SUCCESS;
}