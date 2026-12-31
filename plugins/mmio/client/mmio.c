/* SPDX-License-Identifier: ISC */
#include <string.h>
#include <kaihen.h>
#include "mmio.h"

#define BadInput MAKERESULT(Module_Libnx, LibnxError_BadInput)

Result mmioOpen(Service* hen, const char* folder, MmioSession* out)
{
    HenPluginName name;

    if (strlen(folder) >= sizeof(name.name))
        return BadInput;
    memset(&name, 0, sizeof(name));
    strcpy(name.name, folder);
    return henOpenPlugin(hen, &name, &out->service);
}

void mmioClose(MmioSession* session)
{
    serviceClose(&session->service);
}

Result mmioInfo(MmioSession* session, u32* mapped)
{
    return serviceDispatchOut(&session->service, MmioCmd_Info, *mapped);
}

Result mmioList(MmioSession* session, u32 index, MmioListReply* out)
{
    return serviceDispatchInOut(&session->service, MmioCmd_List, index, *out);
}

Result mmioRead32(MmioSession* session, u64 pa, u32* value)
{
    return serviceDispatchInOut(&session->service, MmioCmd_Read32, pa, *value);
}

Result mmioWrite32(MmioSession* session, u64 pa, u32 value)
{
    const MmioWriteRequest request = {pa, value, 0};

    return serviceDispatchIn(&session->service, MmioCmd_Write32, request);
}
