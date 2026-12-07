using System.Text.Json;
using Msm5xxx.Desktop.Core;
using Xunit;

namespace Msm5xxx.Desktop.Core.Tests;

public class KeypadLayoutTests
{
    [Fact]
    public void LayoutReadsSpansAndNestedNavigationWithLegacyDefaults()
    {
        using var document = JsonDocument.Parse("""
            {"language":"en","keys":[
              {"label":"soft_l","bit":23,"row":0,"column":1,"column_span":3,"text":"Soft L","accessible_name":"Soft L"},
              {"label":"up","bit":1,"row":0,"column":1,"group":"navigation","text":"Up","accessible_name":"Up"}],
             "navigation":{"row":1,"column":2,"column_span":4,"row_span":2},
             "metrics":[],"keyboard":{},"key_hold_ms":50}
            """);
        var layout = document.RootElement.As<KeypadLayout>();
        Assert.Equal(3, layout.Keys[0].ColumnSpan);
        Assert.Null(layout.Keys[0].Group);
        Assert.Equal(1, layout.Keys[1].ColumnSpan);
        Assert.Equal("navigation", layout.Keys[1].Group);
        Assert.Equal(new NavigationLayout(1, 2, 4, 2), layout.Navigation);
        using var legacy = JsonDocument.Parse("""
            {"language":"en","keys":[],"metrics":[],"keyboard":{},"key_hold_ms":50}
            """);
        Assert.Null(legacy.RootElement.As<KeypadLayout>().Navigation);
    }
}
