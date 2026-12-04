using System;
using System.ServiceProcess;

namespace ScriptKiddieShield
{
    internal sealed class ShieldService : ServiceBase
    {
        public const string Name = "ScriptKiddieShield";
        private readonly bool _audit;
        private Shield _shield;

        public ShieldService(bool audit)
        {
            _audit = audit;
            ServiceName = Name;
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            _shield = new Shield(_audit);
            _shield.Start();
        }

        protected override void OnStop()
        {
            if (_shield != null) _shield.Dispose();
        }

        protected override void OnShutdown()
        {
            OnStop();
        }
    }
}
