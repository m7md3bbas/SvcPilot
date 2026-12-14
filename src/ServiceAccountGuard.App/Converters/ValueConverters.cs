using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.App.Converters;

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

public sealed class StateToBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var state = value?.ToString() ?? string.Empty;
        return state.ToLowerInvariant() switch
        {
            "running" => Brush("#DCFCE7"),
            "stopped" => Brush("#FEE2E2"),
            "paused" or "startpending" or "stoppending" => Brush("#FEF3C7"),
            _ => Brush("#E2E8F0")
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush Brush(string hex) =>
        (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
}

public sealed class StateToForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var state = value?.ToString() ?? string.Empty;
        return state.ToLowerInvariant() switch
        {
            "running" => Brush("#166534"),
            "stopped" => Brush("#B91C1C"),
            "paused" or "startpending" or "stoppending" => Brush("#92400E"),
            _ => Brush("#334155")
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush Brush(string hex) =>
        (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
}

public sealed class KindToBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value is ServiceKind.SqlServerService
            ? (SolidColorBrush)new BrushConverter().ConvertFromString("#F3E8FF")!
            : (SolidColorBrush)new BrushConverter().ConvertFromString("#E0F2FE")!;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class KindToForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value is ServiceKind.SqlServerService
            ? (SolidColorBrush)new BrushConverter().ConvertFromString("#6B21A8")!
            : (SolidColorBrush)new BrushConverter().ConvertFromString("#075985")!;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SeverityToBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        HealthSeverity.Healthy => Brush("#F0FDF4"),
        HealthSeverity.Warning => Brush("#FFFBEB"),
        HealthSeverity.Critical => Brush("#FEF2F2"),
        _ => Brush("#F8FAFC")
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush Brush(string hex) =>
        (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
}

public sealed class SeverityToBorderConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        HealthSeverity.Healthy => Brush("#BBF7D0"),
        HealthSeverity.Warning => Brush("#FDE68A"),
        HealthSeverity.Critical => Brush("#FECACA"),
        _ => Brush("#E2E8F0")
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush Brush(string hex) =>
        (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
}

public sealed class SeverityToForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        HealthSeverity.Healthy => Brush("#166534"),
        HealthSeverity.Warning => Brush("#92400E"),
        HealthSeverity.Critical => Brush("#991B1B"),
        _ => Brush("#334155")
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush Brush(string hex) =>
        (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
}
