// Compile only. Validate the managed callback offsets against the installed x64 Windows SDK.
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <stddef.h>
static_assert(sizeof(void*) == 8, "x64 required");
static_assert(offsetof(FWPM_NET_EVENT1, type) == 144, "event type");
static_assert(offsetof(FWPM_NET_EVENT1, classifyDrop) == 152, "event data");
static_assert(offsetof(FWPM_NET_EVENT_HEADER1, flags) == 8, "flags");
static_assert(offsetof(FWPM_NET_EVENT_HEADER1, ipVersion) == 12, "ip version");
static_assert(offsetof(FWPM_NET_EVENT_HEADER1, ipProtocol) == 16, "protocol");
static_assert(offsetof(FWPM_NET_EVENT_HEADER1, localAddrV4) == 20, "local address");
static_assert(offsetof(FWPM_NET_EVENT_HEADER1, remoteAddrV4) == 36, "remote address");
static_assert(offsetof(FWPM_NET_EVENT_HEADER1, localPort) == 52, "local port");
static_assert(offsetof(FWPM_NET_EVENT_HEADER1, remotePort) == 54, "remote port");
static_assert(offsetof(FWPM_NET_EVENT_HEADER1, appId) == 64, "app ID");
static_assert(offsetof(FWPM_NET_EVENT_CLASSIFY_DROP1, msFwpDirection) == 24, "direction");
static_assert(offsetof(FWPM_NET_EVENT_CLASSIFY_DROP1, isLoopback) == 28, "loopback");
static_assert(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP == 3, "classify drop ID");
