using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.App.Converters;

/// <summary>
/// Static frozen brush palette to guarantee zero heap allocations and zero GC churn
/// during high-speed WPF DataGrid scrolling and container recycling.
/// </summary>
internal static class FrozenBrushes
{
    public static readonly SolidColorBrush RunningDot = Freeze(0x16, 0xA3, 0x4A);
    public static readonly SolidColorBrush StoppedDot = Freeze(0xDC, 0x26, 0x26);
    public static readonly SolidColorBrush PendingDot = Freeze(0xD9, 0x77, 0x06);
    public static readonly SolidColorBrush UnknownDot = Freeze(0x9C, 0xA3, 0xAF);

    public static readonly SolidColorBrush RunningBg = Freeze(0xEC, 0xFD, 0xF5);
    public static readonly SolidColorBrush StoppedBg = Freeze(0xFE, 0xF2, 0xF2);
    public static readonly SolidColorBrush PendingBg = Freeze(0xFF, 0xFB, 0xEB);
    public static readonly SolidColorBrush NeutralBg = Freeze(0xF3, 0xF4, 0xF6);

    public static readonly SolidColorBrush RunningFg = Freeze(0x16, 0x65, 0x34);
    public static readonly SolidColorBrush StoppedFg = Freeze(0xB9, 0x1C, 0x1C);
    public static readonly SolidColorBrush PendingFg = Freeze(0x92, 0x40, 0x0E);
    public static readonly SolidColorBrush NeutralFg = Freeze(0x4B, 0x55, 0x63);

    public static readonly SolidColorBrush SqlBg = Freeze(0xF5, 0xF3, 0xFF);
    public static readonly SolidColorBrush SqlFg = Freeze(0x5B, 0x21, 0xB6);
    public static readonly SolidColorBrush WinBg = Freeze(0xF3, 0xF4, 0xF6);
    public static readonly SolidColorBrush WinFg = Freeze(0x37, 0x41, 0x51);

    public static readonly SolidColorBrush HealthyBg = Freeze(0xF0, 0xFD, 0xF4);
    public static readonly SolidColorBrush HealthyBorder = Freeze(0xBB, 0xF7, 0xD0);
    public static readonly SolidColorBrush WarningBg = Freeze(0xFF, 0xFB, 0xEB);
    public static readonly SolidColorBrush WarningBorder = Freeze(0xFD, 0xE6, 0x8A);
    public static readonly SolidColorBrush CriticalBg = Freeze(0xFE, 0xF2, 0xF2);
    public static readonly SolidColorBrush CriticalBorder = Freeze(0xFE, 0xCA, 0xCA);
    public static readonly SolidColorBrush CriticalFg = Freeze(0x99, 0x1B, 0x1B);
    public static readonly SolidColorBrush NeutralBorder = Freeze(0xE5, 0xE7, 0xEB);

    private static SolidColorBrush Freeze(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is bool b ? !b : true;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is bool b ? !b : false;
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var flag = value is bool b && b;
        if (parameter?.ToString()?.Equals("Inverse", StringComparison.OrdinalIgnoreCase) == true)
        {
            flag = !flag;
        }

        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is Visibility v && v == Visibility.Visible;
}

public sealed class StateToDotBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var state = value as string;
        if (string.Equals(state, "Running", StringComparison.OrdinalIgnoreCase)) return FrozenBrushes.RunningDot;
        if (string.Equals(state, "Stopped", StringComparison.OrdinalIgnoreCase)) return FrozenBrushes.StoppedDot;
        if (string.Equals(state, "Paused", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(state, "StartPending", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(state, "StopPending", StringComparison.OrdinalIgnoreCase))
        {
            return FrozenBrushes.PendingDot;
        }

        return FrozenBrushes.UnknownDot;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class StateToBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var state = value as string;
        if (string.Equals(state, "Running", StringComparison.OrdinalIgnoreCase)) return FrozenBrushes.RunningBg;
        if (string.Equals(state, "Stopped", StringComparison.OrdinalIgnoreCase)) return FrozenBrushes.StoppedBg;
        if (string.Equals(state, "Paused", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(state, "StartPending", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(state, "StopPending", StringComparison.OrdinalIgnoreCase))
        {
            return FrozenBrushes.PendingBg;
        }

        return FrozenBrushes.NeutralBg;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class StateToForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var state = value as string;
        if (string.Equals(state, "Running", StringComparison.OrdinalIgnoreCase)) return FrozenBrushes.RunningFg;
        if (string.Equals(state, "Stopped", StringComparison.OrdinalIgnoreCase)) return FrozenBrushes.StoppedFg;
        if (string.Equals(state, "Paused", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(state, "StartPending", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(state, "StopPending", StringComparison.OrdinalIgnoreCase))
        {
            return FrozenBrushes.PendingFg;
        }

        return FrozenBrushes.NeutralFg;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class KindToBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is ServiceKind.SqlServerService ? FrozenBrushes.SqlBg : FrozenBrushes.WinBg;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class KindToForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is ServiceKind.SqlServerService ? FrozenBrushes.SqlFg : FrozenBrushes.WinFg;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SeverityToBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        HealthSeverity.Healthy => FrozenBrushes.HealthyBg,
        HealthSeverity.Warning => FrozenBrushes.WarningBg,
        HealthSeverity.Critical => FrozenBrushes.CriticalBg,
        _ => FrozenBrushes.NeutralBg
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SeverityToBorderConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        HealthSeverity.Healthy => FrozenBrushes.HealthyBorder,
        HealthSeverity.Warning => FrozenBrushes.WarningBorder,
        HealthSeverity.Critical => FrozenBrushes.CriticalBorder,
        _ => FrozenBrushes.NeutralBorder
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SeverityToForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        HealthSeverity.Healthy => FrozenBrushes.RunningFg,
        HealthSeverity.Warning => FrozenBrushes.PendingFg,
        HealthSeverity.Critical => FrozenBrushes.CriticalFg,
        _ => FrozenBrushes.NeutralFg
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
