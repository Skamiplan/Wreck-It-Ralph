using WreckItRalph.Models;

namespace WreckItRalph.Tests.Models;

public class SeverityTests
{
    [Theory]
    [InlineData("CRITICAL", Severity.Critical)]
    [InlineData("HIGH", Severity.High)]
    [InlineData("MEDIUM", Severity.Medium)]
    [InlineData("LOW", Severity.Low)]
    [InlineData("INFO", Severity.Info)]
    [InlineData("INFORMATIONAL", Severity.Info)]
    [InlineData("critical", Severity.Critical)]
    [InlineData("High", Severity.High)]
    public void Parse_ValidValues_ReturnsCorrectSeverity(string input, Severity expected)
    {
        var result = SeverityExtensions.Parse(input);

        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("UNKNOWN")]
    [InlineData("INVALID")]
    [InlineData("")]
    public void Parse_InvalidValues_ReturnsInfo(string input)
    {
        var result = SeverityExtensions.Parse(input);

        Assert.Equal(Severity.Info, result);
    }

    [Fact]
    public void GetColor_ReturnsExpectedColors()
    {
        Assert.Equal("red", Severity.Critical.GetColor());
        Assert.Equal("orangered1", Severity.High.GetColor());
        Assert.Equal("yellow", Severity.Medium.GetColor());
        Assert.Equal("cyan", Severity.Low.GetColor());
        Assert.Equal("grey", Severity.Info.GetColor());
    }

    [Fact]
    public void Severity_Ordering_CorrectOrder()
    {
        Assert.True(Severity.Critical > Severity.High);
        Assert.True(Severity.High > Severity.Medium);
        Assert.True(Severity.Medium > Severity.Low);
        Assert.True(Severity.Low > Severity.Info);
    }
}
