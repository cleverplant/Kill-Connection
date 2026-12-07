using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.UI;

/// <summary>
/// Генерирует компактные чёткие иконки трея для трёх состояний (Зелёная, Красная, Серая) без внешних .ico файлов.
/// </summary>
internal static class TrayIconRenderer
{
    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public static Icon CreateStatusIcon(TrayStatus status)
    {
        var fillColor = status switch
        {
            TrayStatus.Green => Color.FromArgb(46, 175, 80),
            TrayStatus.Red => Color.FromArgb(220, 53, 69),
            _ => Color.FromArgb(130, 138, 145)
        };

        var borderColor = Color.FromArgb(30, 34, 40);

        using var bitmap = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bitmap);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.Transparent);

        using var outerBrush = new SolidBrush(fillColor);
        using var borderPen = new Pen(borderColor, 2.2f);
        g.FillEllipse(outerBrush, 3, 3, 26, 26);
        g.DrawEllipse(borderPen, 3, 3, 26, 26);

        // Внутренний символ щита/точки для читаемости на светлой и тёмной панели задач
        using var innerPen = new Pen(Color.White, 2.5f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        if (status == TrayStatus.Green)
        {
            g.DrawLines(innerPen, new[] { new Point(10, 16), new Point(14, 20), new Point(22, 11) });
        }
        else if (status == TrayStatus.Red)
        {
            g.DrawLine(innerPen, 11, 11, 21, 21);
            g.DrawLine(innerPen, 21, 11, 11, 21);
        }
        else
        {
            g.DrawLine(innerPen, 10, 16, 22, 16);
        }

        var hIcon = bitmap.GetHicon();
        try
        {
            using var temp = Icon.FromHandle(hIcon);
            return (Icon)temp.Clone();
        }
        finally
        {
            _ = DestroyIcon(hIcon);
        }
    }
}
