namespace Msm5xxx.Desktop.Core;

public sealed record InputMatrix(int Rows, int Columns, int?[][] Codes);
public sealed record MatrixBinding(int Bit, int Row, int Column, string Source);
public sealed record MatrixRole(int Bit, string AccessibleName);
public sealed record MatrixCatalogue(MatrixRole[] Keys);

public static class MatrixCell
{
    public static string Describe(int? code, IEnumerable<MatrixBinding> bindings, IEnumerable<MatrixRole> roles, int row, int column, Func<string, string> source)
    {
        var name = code switch
        {
            >= 0x30 and <= 0x39 => ((char)code.Value).ToString(),
            0x2a => "*", 0x23 => "#", 0x50 => "SEND", 0x51 => "END", 0x52 => "CLR", _ => "–"
        };
        var names = roles.ToDictionary(role => role.Bit, role => role.AccessibleName);
        var routes = bindings.Where(binding => binding.Row == row && binding.Column == column)
            .Select(binding => $"{names.GetValueOrDefault(binding.Bit, binding.Bit.ToString())} ({source(binding.Source)})");
        var suffix = string.Join(", ", routes);
        return $"{(code.HasValue ? $"0x{code:X2}" : "–")}\n{name}" + (suffix.Length == 0 ? "" : " · " + suffix);
    }
}
