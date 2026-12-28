// Intentionally empty. The Gnyida UI is fully local and does NOT call the Agent's HTTP API
// or open any browser dashboard. (Earlier versions routed privileged actions to the Agent's
// web API, which requires a tray-minted token an external process cannot obtain. That path
// was removed - this app does everything in-process.)
namespace GnyidaUI { }
