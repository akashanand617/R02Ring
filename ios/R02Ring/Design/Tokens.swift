import SwiftUI
#if os(iOS)
import UIKit
#endif

/// Design tokens from the R02 handoff. Every color resolves per trait, so the whole
/// app follows the Appearance setting (Device, Light or Dark).
enum Tok {
    // MARK: Color
    static let ink        = Color(light: 0xF4F6F4, dark: 0x070A08) // screen ground
    static let inkRaised  = Color(light: 0xE8EDE9, dark: 0x0B110D) // row press background
    static let hairline   = Color(light: 0xD3DDD6, dark: 0x16241B) // 1px rules, inactive toggle track
    static let dim        = Color(light: 0x62756A, dark: 0x627D69) // tertiary text, chevrons, goal line
    static let muted      = Color(light: 0x4E6355, dark: 0x7C9682) // secondary/label text
    static let text       = Color(light: 0x0E1A12, dark: 0xE8F2EA) // primary text
    static let accent     = Color(light: 0x167A42, dark: 0x3DDC84) // active state, primary series, average line
    static let accentDeep = Color(light: 0x1F9D55, dark: 0x2B8F5C) // secondary series
    static let series3    = Color(light: 0x9FC3AC, dark: 0x27482F) // tertiary series (light sleep)
    /// Needs-attention state (a permission to grant).
    static let warn       = Color(light: 0xA15C00, dark: 0xE8B04A)
    static let danger     = Color(light: 0xB3261E, dark: 0xE06A6A)

    // Today's hypnogram uses its own ramp (5a) — brighter than the detail-screen series.
    static let sleepDeep  = Color(light: 0x167A42, dark: 0x3DDC84)
    static let sleepLight = Color(light: 0x4FB27A, dark: 0x27965A)
    static let sleepREM   = Color(light: 0x9FCFB2, dark: 0x1F5C38)
    static let sleepAwake = Color(light: 0xD3DDD6, dark: 0x16241B)

    // MARK: Metrics
    static let side: CGFloat = 20          // screen side margin
    static let hairlineWidth: CGFloat = 1
    static let rowMinHeight: CGFloat = 46
    static let settingsRowHeight: CGFloat = 52
    static let tapTarget: CGFloat = 44

    /// The design's 62pt top padding stands in for the safe area; on device the status bar
    /// eats 59 of it, so content sits this far below the safe-area top.
    static let headerTopPad: CGFloat = 4
}

// MARK: - Type
//
// JetBrains Mono and Instrument Serif are not bundled; the handoff sanctions
// SF Mono / New York as substitutes, which is what `.monospaced` / `.serif` resolve to.

extension Font {
    static func mono(_ size: CGFloat, _ weight: Font.Weight = .regular) -> Font {
        .system(size: size, weight: weight, design: .monospaced)
    }
    static func serif(_ size: CGFloat) -> Font {
        .system(size: size, weight: .regular, design: .serif)
    }
}

extension View {
    /// 11pt uppercase mono with the design's 0.08em tracking — nav and section labels.
    func labelType(_ size: CGFloat = 11, tracking: CGFloat = 0.08) -> some View {
        self.font(.mono(size)).tracking(size * tracking).textCase(.uppercase)
    }
}

extension Color {
    /// A color that resolves to `light` or `dark` with the current interface style.
    init(light: UInt32, dark: UInt32) {
        #if os(iOS)
        self.init(UIColor { traits in
            UIColor(Color(hex: traits.userInterfaceStyle == .dark ? dark : light))
        })
        #else
        self.init(hex: dark)
        #endif
    }

    init(hex: UInt32) {
        self.init(
            .sRGB,
            red:   Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8)  & 0xFF) / 255,
            blue:  Double( hex        & 0xFF) / 255,
            opacity: 1
        )
    }
}
