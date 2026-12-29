// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MadeUp",
    platforms: [.iOS(.v17)],
    products: [.library(name: "MadeUp", targets: ["MadeUp"])],
    targets: [
        .target(name: "MadeUp"),
        .testTarget(name: "MadeUpTests", dependencies: ["MadeUp"]),
    ]
)
