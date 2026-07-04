#include "../include/UsbUtils.h"

#include <windows.h>
#include <setupapi.h>
#include <devguid.h>

#pragma comment(lib, "setupapi.lib")


int getUsbDeviceCount() {
    HDEVINFO deviceInfoSet = SetupDiGetClassDevs(&GUID_DEVCLASS_USB, 
        NULL, 
        NULL, 
        DIGCF_PRESENT
    );

    if (deviceInfoSet == INVALID_HANDLE_VALUE) {
        return 0;
    }

    SP_DEVINFO_DATA devvInfoData;
    devvInfoData.cbSize = sizeof(SP_DEVINFO_DATA);

    int count = 0;
    for (DWORD i = 0; SetupDiEnumDeviceInfo(deviceInfoSet, i, &devvInfoData); ++i) {
        count++;
    }
    SetupDiDestroyDeviceInfoList(deviceInfoSet);
    return count;

}