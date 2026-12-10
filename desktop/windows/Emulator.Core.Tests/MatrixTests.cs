using System.Text.Json;
using Msm5xxx.Desktop.Core;
using Xunit;

namespace Msm5xxx.Desktop.Core.Tests;

public class MatrixTests
{
    [Fact]
    public void DescribesCodesAndAllRoutesAndReadsCatalogueWithoutGridCoordinates()
    {
        using var json = JsonDocument.Parse("""{"keys":[{"bit":28,"row":null,"column":null,"accessible_name":"Shortcut"}]}""");
        var roles = json.RootElement.As<MatrixCatalogue>().Keys;
        var routes = new[] { new MatrixBinding(28, 0, 1, "user"), new MatrixBinding(1, 0, 1, "detected") };
        Assert.Equal("0x00\n– · Shortcut (user), 1 (detected)", MatrixCell.Describe(0, routes, roles, 0, 1, s => s));
        Assert.Equal("0xFF\n–", MatrixCell.Describe(255, routes, roles, 1, 0, s => s));
        Assert.Equal("–\n–", MatrixCell.Describe(null, routes, roles, 1, 0, s => s));
    }
}
