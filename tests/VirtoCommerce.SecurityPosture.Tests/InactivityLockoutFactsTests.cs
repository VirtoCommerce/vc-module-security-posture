using System.Collections.Generic;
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
}
