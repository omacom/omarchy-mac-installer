import SwiftUI

enum InstallerPageMetrics {
  static let columnWidth: CGFloat = 600
  static let columnMargin: CGFloat = 32
}

/// A pinned masthead, a centered/scrollable content column, and a persistent
/// bottom action bar so window height and button placement stay steady across
/// every installer phase.
struct InstallerPageLayout<Header: View, Content: View, Actions: View>: View {
  var contentAlignment: Alignment = .top
  var footerAlignment: Alignment = .trailing
  @ViewBuilder let header: () -> Header
  @ViewBuilder let content: () -> Content
  @ViewBuilder let actions: () -> Actions

  var body: some View {
    VStack(spacing: 0) {
      header()
        .padding(.horizontal, Space.xl)
        .frame(maxWidth: .infinity, alignment: .center)
        .padding(.top, Space.xxl + Space.xxs)
        .padding(.bottom, Space.s)
      GeometryReader { proxy in
        ScrollView(.vertical) {
          content()
            .inPageColumn()
            .padding(.vertical, Space.s)
            .frame(
              maxWidth: .infinity,
              minHeight: proxy.size.height,
              alignment: contentAlignment
            )
        }
        .scrollBounceBehavior(.basedOnSize)
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
      actions()
        .frame(
          maxWidth: .infinity,
          minHeight: OmarchyTheme.buttonHeight,
          alignment: footerAlignment
        )
        .padding(.horizontal, Space.l + Space.xs)
        .padding(.top, Space.s)
        .padding(.bottom, Space.l + Space.xs)
        .background(OmarchyTheme.window)
    }
  }
}

extension View {
  /// The page column shared by the masthead, the content, and the footer.
  func inPageColumn(alignment: Alignment = .leading) -> some View {
    frame(maxWidth: InstallerPageMetrics.columnWidth, alignment: alignment)
      .padding(.horizontal, InstallerPageMetrics.columnMargin)
      .frame(maxWidth: .infinity)
  }
}
