using WreckItRalph.Services;
using WreckItRalph.Models;
using Xunit;

namespace WreckItRalph.Tests.Services;

public class ReconArtifactServiceTests : IDisposable
{
    private readonly string _testDir;
    private readonly ReconArtifactService _service;

    public ReconArtifactServiceTests()
    {
        _testDir = Path.Combine(Path.GetTempPath(), $"wreck-test-{Guid.NewGuid()}");
        Directory.CreateDirectory(_testDir);
        _service = new ReconArtifactService(_testDir, preserveArtifacts: true, verbose: false);
    }

    public void Dispose()
    {
        if (Directory.Exists(_testDir))
        {
            Directory.Delete(_testDir, recursive: true);
        }
    }

    [Fact]
    public async Task ProcessIterationArtifactsAsync_DetectsNetworkFiles()
    {
        // Arrange
        var networkFile = Path.Combine(_testDir, "homepage_network.txt");
        await File.WriteAllTextAsync(networkFile, "GET /api/test HTTP/1.1");

        // Act
        var count = await _service.ProcessIterationArtifactsAsync(1, "Reconnaissance", CancellationToken.None);

        // Assert
        Assert.Equal(1, count);
        Assert.False(File.Exists(networkFile)); // Should be moved
        Assert.True(Directory.Exists(Path.Combine(_testDir, "reconnaissance", "iter_0001")));
    }

    [Fact]
    public async Task ProcessIterationArtifactsAsync_DetectsSnapshotFiles()
    {
        // Arrange
        var snapshotFile = Path.Combine(_testDir, "login_snapshot.md");
        await File.WriteAllTextAsync(snapshotFile, "# Page Snapshot\n\n<html>...</html>");

        // Act
        var count = await _service.ProcessIterationArtifactsAsync(1, "Reconnaissance", CancellationToken.None);

        // Assert
        Assert.Equal(1, count);
        Assert.False(File.Exists(snapshotFile)); // Should be moved
    }

    [Fact]
    public async Task ProcessIterationArtifactsAsync_IgnoresNonArtifactFiles()
    {
        // Arrange
        var randomFile = Path.Combine(_testDir, "random.txt");
        await File.WriteAllTextAsync(randomFile, "This is not an artifact");

        // Act
        var count = await _service.ProcessIterationArtifactsAsync(1, "Reconnaissance", CancellationToken.None);

        // Assert
        Assert.Equal(0, count);
        Assert.True(File.Exists(randomFile)); // Should not be moved
    }

    [Fact]
    public async Task GetSummary_ReturnsCorrectCounts()
    {
        // Arrange
        await File.WriteAllTextAsync(Path.Combine(_testDir, "test_network.txt"), "content");
        await File.WriteAllTextAsync(Path.Combine(_testDir, "test_snapshot.md"), "content");

        // Act
        await _service.ProcessIterationArtifactsAsync(1, "Reconnaissance", CancellationToken.None);
        var summary = _service.GetSummary();

        // Assert
        Assert.Equal(2, summary.TotalArtifacts);
        Assert.Equal(1, summary.NetworkArtifacts);
        Assert.Equal(1, summary.SnapshotArtifacts);
    }

    [Fact]
    public async Task GetArtifactsByIteration_FiltersCorrectly()
    {
        // Arrange
        await File.WriteAllTextAsync(Path.Combine(_testDir, "test1_network.txt"), "content");
        await _service.ProcessIterationArtifactsAsync(1, "Reconnaissance", CancellationToken.None);

        await File.WriteAllTextAsync(Path.Combine(_testDir, "test2_network.txt"), "content");
        await _service.ProcessIterationArtifactsAsync(2, "Reconnaissance", CancellationToken.None);

        // Act
        var iter1Artifacts = _service.GetArtifactsByIteration(1).ToList();
        var iter2Artifacts = _service.GetArtifactsByIteration(2).ToList();

        // Assert
        Assert.Single(iter1Artifacts);
        Assert.Single(iter2Artifacts);
    }

    [Fact]
    public async Task CleanupArtifactsAsync_RemovesDirectoryWhenNotPreserving()
    {
        // Arrange
        var serviceNoPreserve = new ReconArtifactService(_testDir, preserveArtifacts: false, verbose: false);
        await File.WriteAllTextAsync(Path.Combine(_testDir, "test_network.txt"), "content");
        await serviceNoPreserve.ProcessIterationArtifactsAsync(1, "Reconnaissance", CancellationToken.None);

        // Act
        await serviceNoPreserve.CleanupArtifactsAsync(CancellationToken.None);

        // Assert
        Assert.False(Directory.Exists(Path.Combine(_testDir, "reconnaissance")));
    }

    [Fact]
    public async Task CleanupArtifactsAsync_PreservesDirectoryWhenConfigured()
    {
        // Arrange
        await File.WriteAllTextAsync(Path.Combine(_testDir, "test_network.txt"), "content");
        await _service.ProcessIterationArtifactsAsync(1, "Reconnaissance", CancellationToken.None);

        // Act
        await _service.CleanupArtifactsAsync(CancellationToken.None);

        // Assert
        Assert.True(Directory.Exists(Path.Combine(_testDir, "reconnaissance")));
    }
}
