using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Data.Facts;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

public class InactivityLockoutFactsTests
{
    [Fact]
    public void Evaluate_Should_ReturnLongestBackofficePeriod_When_BackofficeTypesAreLocked()
    {
        // Arrange
        var values = Values(adminDays: 90, managerDays: 60);

        // Act
        var result = InactivityLockoutFacts.Evaluate(values);

        // Assert
        Assert.Equal(new InactivityLockout(true, 90), result);
    }

    [Fact]
    public void Evaluate_Should_TakeDaysOfDefaultPolicy_When_DaysOfTypeAreEmpty()
    {
        // Arrange
        var values = Values(adminDays: null, managerDays: 60);
        values["AccountLockout.Inactivity.DefaultPolicy.DaysUntilLock"] = 365;

        // Act
        var result = InactivityLockoutFacts.Evaluate(values);

        // Assert
        Assert.Equal(new InactivityLockout(true, 365), result);
    }

    [Fact]
    public void Evaluate_Should_ReturnOff_When_ModuleIsNotInstalled()
    {
        // Act
        var result = InactivityLockoutFacts.Evaluate(new Dictionary<string, object>());

        // Assert
        Assert.Equal(InactivityLockout.Off, result);
    }

    [Fact]
    public void Evaluate_Should_ReturnOff_When_JobIsOff()
    {
        // Arrange
        var values = Values(adminDays: 90, managerDays: 90);
        values[InactivityLockoutFacts.JobEnabledSetting] = false;

        // Act
        var result = InactivityLockoutFacts.Evaluate(values);

        // Assert
        Assert.Equal(InactivityLockout.Off, result);
    }

    [Theory]
    [InlineData("NotifyOnly")]
    [InlineData("Off")]
    public void Evaluate_Should_ReturnOff_When_BackofficeTypeIsNotLocked(string managerMode)
    {
        // Arrange
        var values = Values(adminDays: 90, managerDays: 90);
        values["AccountLockout.Inactivity.Manager.Mode"] = managerMode;

        // Act
        var result = InactivityLockoutFacts.Evaluate(values);

        // Assert
        Assert.Equal(InactivityLockout.Off, result);
    }

    [Theory]
    [InlineData("7,1")]
    [InlineData("30")]
    [InlineData("0")]
    [InlineData("seven")]
    public void Evaluate_Should_ReturnOff_When_ModuleDoesNotApplyPolicyBecauseOfWarningDays(string warningDays)
    {
        // Arrange
        var values = Values(adminDays: 90, managerDays: 7);
        values["AccountLockout.Inactivity.Manager.WarningDays"] = warningDays;

        // Act
        var result = InactivityLockoutFacts.Evaluate(values);

        // Assert
        Assert.Equal(InactivityLockout.Off, result);
    }

    [Fact]
    public void Evaluate_Should_CheckWarningDaysOfDefaultPolicy_When_WarningDaysOfTypeAreEmpty()
    {
        // Arrange
        var values = Values(adminDays: 90, managerDays: 7);
        values["AccountLockout.Inactivity.DefaultPolicy.WarningDays"] = "7,1";

        // Act
        var result = InactivityLockoutFacts.Evaluate(values);

        // Assert
        Assert.Equal(InactivityLockout.Off, result);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("3,1")]
    public void Evaluate_Should_ReturnPeriod_When_WarningDaysAreBelowDaysUntilLock(string warningDays)
    {
        // Arrange
        var values = Values(adminDays: 90, managerDays: 7);
        values["AccountLockout.Inactivity.Manager.WarningDays"] = warningDays;

        // Act
        var result = InactivityLockoutFacts.Evaluate(values);

        // Assert
        Assert.Equal(new InactivityLockout(true, 90), result);
    }

    [Fact]
    public async Task ReadSettingValuesAsync_Should_ReadRegisteredSettingsWithDefaults_When_ModuleIsInstalled()
    {
        // Arrange
        var settingsManager = new FakeSettings(
            [
                new SettingDescriptor { Name = InactivityLockoutFacts.JobEnabledSetting, DefaultValue = false },
                new SettingDescriptor { Name = "AccountLockout.Inactivity.Administrator.Mode", DefaultValue = "Lock" },
            ],
            new Dictionary<string, object> { [InactivityLockoutFacts.JobEnabledSetting] = true });

        // Act
        var result = await InactivityLockoutFacts.ReadSettingValuesAsync(settingsManager);

        // Assert
        Assert.Equal(2, result.Count);
        Assert.Equal(true, result[InactivityLockoutFacts.JobEnabledSetting]);
        Assert.Equal("Lock", result["AccountLockout.Inactivity.Administrator.Mode"]);
    }

    [Fact]
    public async Task ReadSettingValuesAsync_Should_ReturnNoValues_When_ModuleIsNotInstalled()
    {
        // Arrange
        var settingsManager = new FakeSettings([], new Dictionary<string, object>());

        // Act
        var result = await InactivityLockoutFacts.ReadSettingValuesAsync(settingsManager);

        // Assert
        Assert.Empty(result);
    }

    private static Dictionary<string, object> Values(int? adminDays, int? managerDays)
    {
        return new Dictionary<string, object>
        {
            [InactivityLockoutFacts.JobEnabledSetting] = true,
            ["AccountLockout.Inactivity.Administrator.Mode"] = "Lock",
            ["AccountLockout.Inactivity.Administrator.DaysUntilLock"] = adminDays,
            ["AccountLockout.Inactivity.Manager.Mode"] = "Lock",
            ["AccountLockout.Inactivity.Manager.DaysUntilLock"] = managerDays,
        };
    }

    private sealed class FakeSettings(IList<SettingDescriptor> registeredSettings, IDictionary<string, object> values) : ISettingsManager
    {
        public IEnumerable<SettingDescriptor> AllRegisteredSettings => registeredSettings;

        public Task<ObjectSettingEntry> GetObjectSettingAsync(string name, string objectType = null, string objectId = null)
        {
            var descriptor = registeredSettings.Single(x => x.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

            return Task.FromResult(new ObjectSettingEntry(descriptor) { Value = values.TryGetValue(name, out var value) ? value : null });
        }

        public Task<IEnumerable<ObjectSettingEntry>> GetObjectSettingsAsync(IEnumerable<string> names, string objectType = null, string objectId = null) => throw new NotSupportedException();
        public Task SaveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings) => throw new NotSupportedException();
        public Task RemoveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings) => throw new NotSupportedException();
        public void RegisterSettings(IEnumerable<SettingDescriptor> settings, string moduleId = null) => throw new NotSupportedException();
        public void RegisterSettingsForType(IEnumerable<SettingDescriptor> settings, string typeName) => throw new NotSupportedException();
        public IEnumerable<SettingDescriptor> GetSettingsForType(string typeName) => throw new NotSupportedException();
        public IDictionary<string, string[]> GetSettingTypeAssignments() => throw new NotSupportedException();
    }
}
