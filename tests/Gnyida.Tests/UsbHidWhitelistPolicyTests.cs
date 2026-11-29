using System.Collections.Generic;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    public sealed class UsbHidWhitelistPolicyTests
    {
        [Fact]
        public void StartupUsbIdentity_IsTrustedWhenItReconnects()
        {
            var baseline = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase)
            {
                @"USB\VID_1234&PID_5678\SERIAL-A"
            };

            Assert.True(UsbHidWhitelist.IsBaselineUsbReconnection(
                @"USB\VID_1234&PID_5678\SERIAL-A", baseline));
        }

        [Fact]
        public void DifferentUsbIdentity_IsNotTrustedByMatchingVendorAndProduct()
        {
            var baseline = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase)
            {
                @"USB\VID_1234&PID_5678\SERIAL-A"
            };

            Assert.False(UsbHidWhitelist.IsBaselineUsbReconnection(
                @"USB\VID_1234&PID_5678\SERIAL-B", baseline));
        }

        [Fact]
        public void BaselineIdentityComparison_IsCaseInsensitive()
        {
            var baseline = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase)
            {
                @"USB\VID_1234&PID_5678\SERIAL-A"
            };

            Assert.True(UsbHidWhitelist.IsBaselineUsbReconnection(
                @"usb\vid_1234&pid_5678\serial-a", baseline));
        }
    }
}
