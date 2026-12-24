#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static int file_exists(const wchar_t *path) {
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES
        && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static void directory_of(const wchar_t *path, wchar_t *out, size_t capacity) {
    const wchar_t *slash = wcsrchr(path, L'\\');
    if (slash == NULL) {
        slash = wcsrchr(path, L'/');
    }
    if (slash == NULL) {
        out[0] = L'\0';
        return;
    }
    size_t length = (size_t)(slash - path);
    if (length >= capacity) {
        length = capacity - 1;
    }
    wcsncpy(out, path, length);
    out[length] = L'\0';
}

static int join_path(
    const wchar_t *directory,
    const wchar_t *relative,
    wchar_t *out,
    size_t capacity
) {
    int written = _snwprintf(out, capacity, L"%ls\\%ls", directory, relative);
    return written >= 0 && (size_t)written < capacity;
}

typedef struct {
    wchar_t *data;
    size_t length;
    size_t capacity;
} WideBuffer;

static int buffer_reserve(WideBuffer *buffer, size_t extra) {
    if (buffer->length + extra + 1 <= buffer->capacity) {
        return 1;
    }
    size_t capacity = buffer->capacity == 0 ? 4096 : buffer->capacity;
    while (capacity < buffer->length + extra + 1) {
        if (capacity > ((size_t)-1) / 2) {
            return 0;
        }
        capacity *= 2;
    }
    wchar_t *data = (wchar_t *)realloc(
        buffer->data,
        capacity * sizeof(wchar_t)
    );
    if (data == NULL) {
        return 0;
    }
    buffer->data = data;
    buffer->capacity = capacity;
    return 1;
}

static int buffer_char(WideBuffer *buffer, wchar_t value) {
    if (!buffer_reserve(buffer, 1)) {
        return 0;
    }
    buffer->data[buffer->length++] = value;
    buffer->data[buffer->length] = L'\0';
    return 1;
}

static int buffer_text(WideBuffer *buffer, const wchar_t *text) {
    size_t length = wcslen(text);
    if (!buffer_reserve(buffer, length)) {
        return 0;
    }
    wmemcpy(buffer->data + buffer->length, text, length);
    buffer->length += length;
    buffer->data[buffer->length] = L'\0';
    return 1;
}

/* Build one argument using the Windows command-line quoting rules. */
static int buffer_quoted(WideBuffer *buffer, const wchar_t *argument) {
    int needs_quotes = argument[0] == L'\0'
        || wcspbrk(argument, L" \t\n\v\"") != NULL;
    if (!needs_quotes) {
        return buffer_text(buffer, argument);
    }
    if (!buffer_char(buffer, L'"')) {
        return 0;
    }
    const wchar_t *cursor = argument;
    for (;;) {
        size_t backslashes = 0;
        while (*cursor == L'\\') {
            backslashes++;
            cursor++;
        }
        if (*cursor == L'\0') {
            for (size_t index = 0; index < backslashes * 2; index++) {
                if (!buffer_char(buffer, L'\\')) {
                    return 0;
                }
            }
            break;
        }
        if (*cursor == L'"') {
            for (size_t index = 0; index < backslashes * 2; index++) {
                if (!buffer_char(buffer, L'\\')) {
                    return 0;
                }
            }
            if (!buffer_char(buffer, L'\\')
                || !buffer_char(buffer, L'"')) {
                return 0;
            }
        } else {
            for (size_t index = 0; index < backslashes; index++) {
                if (!buffer_char(buffer, L'\\')) {
                    return 0;
                }
            }
            if (!buffer_char(buffer, *cursor)) {
                return 0;
            }
        }
        cursor++;
    }
    return buffer_char(buffer, L'"');
}

int wmain(int argc, wchar_t **argv) {
    wchar_t module_path[32768];
    DWORD module_length = GetModuleFileNameW(
        NULL,
        module_path,
        (DWORD)(sizeof(module_path) / sizeof(module_path[0]))
    );
    if (module_length == 0
        || module_length >= sizeof(module_path) / sizeof(module_path[0])) {
        fwprintf(stderr, L"hb-agent: 无法确定启动器路径\n");
        return 1;
    }

    wchar_t directory[32768];
    directory_of(module_path, directory, sizeof(directory) / sizeof(directory[0]));

    wchar_t python[32768];
    const wchar_t *configured = _wgetenv(L"HB_PYTHON");
    if (configured != NULL && configured[0] != L'\0') {
        if (!file_exists(configured)) {
            fwprintf(
                stderr,
                L"hb-agent: HB_PYTHON 指向的 Python 不存在: %ls\n",
                configured
            );
            return 1;
        }
        wcsncpy(python, configured, sizeof(python) / sizeof(python[0]) - 1);
        python[sizeof(python) / sizeof(python[0]) - 1] = L'\0';
    } else {
        wchar_t local_python[32768];
        if (join_path(
                directory,
                L".venv\\Scripts\\python.exe",
                local_python,
                sizeof(local_python) / sizeof(local_python[0])
            ) && file_exists(local_python)) {
            wcsncpy(python, local_python, sizeof(python) / sizeof(python[0]) - 1);
            python[sizeof(python) / sizeof(python[0]) - 1] = L'\0';
        } else {
            DWORD found = SearchPathW(
                NULL,
                L"python.exe",
                NULL,
                (DWORD)(sizeof(python) / sizeof(python[0])),
                python,
                NULL
            );
            if (found == 0 || found >= sizeof(python) / sizeof(python[0])) {
                fwprintf(
                    stderr,
                    L"hb-agent: 找不到 Python 解释器；"
                    L"请设置 HB_PYTHON、在启动器目录创建 .venv，"
                    L"或把 python.exe 加入 PATH\n"
                );
                return 1;
            }
        }
    }

    wchar_t old_pythonpath[32768];
    DWORD old_length = GetEnvironmentVariableW(
        L"PYTHONPATH",
        old_pythonpath,
        (DWORD)(sizeof(old_pythonpath) / sizeof(old_pythonpath[0]))
    );
    if (old_length >= sizeof(old_pythonpath) / sizeof(old_pythonpath[0])) {
        old_length = 0;
        old_pythonpath[0] = L'\0';
    }
    size_t needed = wcslen(directory) + (size_t)old_length + 4;
    wchar_t *new_pythonpath = (wchar_t *)calloc(needed, sizeof(wchar_t));
    if (new_pythonpath == NULL) {
        fwprintf(stderr, L"hb-agent: 内存不足\n");
        return 1;
    }
    wcscpy(new_pythonpath, directory);
    if (old_length > 0) {
        wcscat(new_pythonpath, L";");
        wcscat(new_pythonpath, old_pythonpath);
    }
    SetEnvironmentVariableW(L"PYTHONPATH", new_pythonpath);
    SetEnvironmentVariableW(L"PYTHONUTF8", L"1");
    free(new_pythonpath);

    WideBuffer command = {NULL, 0, 0};
    int built = buffer_quoted(&command, python)
        && buffer_text(&command, L" -m hb_agent.main");
    for (int index = 1; index < argc && built; index++) {
        built = buffer_char(&command, L' ')
            && buffer_quoted(&command, argv[index]);
    }
    if (!built) {
        fwprintf(stderr, L"hb-agent: 构造命令行失败或内存不足\n");
        free(command.data);
        return 1;
    }

    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);

    BOOL created = CreateProcessW(
        python,
        command.data,
        NULL,
        NULL,
        TRUE,
        0,
        NULL,
        NULL,
        &startup,
        &process
    );
    if (!created) {
        DWORD error = GetLastError();
        fwprintf(
            stderr,
            L"hb-agent: 启动 Python 失败 (错误码 %lu)\n",
            (unsigned long)error
        );
        free(command.data);
        return 1;
    }

    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    free(command.data);
    return (int)exit_code;
}
