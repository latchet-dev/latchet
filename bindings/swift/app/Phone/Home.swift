import SwiftUI
import NetworkExtension

@main
struct PhoneApp: App {
    var body: some Scene { WindowGroup { Home() } }
}

struct Home: View {
    @StateObject private var model = Model()
    @State private var form = JoinForm()
    @State private var confirm = false
    @Environment(\.scenePhase) var phase
    private let accent = Color(red: 0, green: 0.53, blue: 0.45)

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                HStack(spacing: 12) {
                    ZStack {
                        Image(systemName: "hexagon.fill").font(.system(size: 46)).foregroundStyle(accent)
                        Text("L").font(.system(size: 25, weight: .black)).foregroundStyle(.white)
                    }
                    Text("Latchet").font(.title.bold())
                }.padding(.bottom, 22)
                if model.needsRecovery {
                    Label("recovery", systemImage: "exclamationmark.circle")
                    if model.state == .connected || model.state == .connecting {
                        Button("stop_action") { model.stop() }
                    } else if model.state == .stopping {
                        Text("stopping")
                    } else {
                        Button("forget", role: .destructive) { confirm = true }
                    }
                } else if let identity = model.identity { status(identity) }
                else if model.signingIn { login }
                else { join }
                if let error = model.error, model.needsRecovery || model.identity != nil || model.signingIn {
                    Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.red)
                }
            }.disabled(model.busy).padding(24).padding(.top, 24)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .tint(accent)
        .task {
            await model.restore()
            #if targetEnvironment(simulator)
            let scene = ProcessInfo.processInfo.environment["SCREEN"]
            form.scanning = scene == "scan"
            confirm = scene == "forget"
            #endif
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in model.refresh() }
        .task(id: phase == .active && model.state == .connected) {
            guard phase == .active && model.state == .connected else { return }
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: 2_000_000_000) } catch { return }
                model.refresh()
            }
        }
        .onChange(of: phase) { if $0 == .active { model.refresh() } }
        .sheet(isPresented: $form.scanning) {
            VStack {
                Text("aim").padding()
                #if targetEnvironment(simulator)
                Color.black.overlay(Image(systemName: "viewfinder").font(.largeTitle).foregroundStyle(.white))
                #else
                Scanner { code in
                    form.scanning = false
                    if let code { model.join(code) } else { model.error = "camera" }
                }
                #endif
                Button("cancel") { form.scanning = false }.padding()
            }
        }
        .alert("forget", isPresented: $confirm) {
            Button("forget", role: .destructive) { Task { await model.forget() } }
            Button("cancel", role: .cancel) {}
        } message: { Text("forget_hint") }
    }

    @ViewBuilder var join: some View {
        Text("join").font(.largeTitle.bold())
        Text("intro").foregroundStyle(.secondary)
        VStack(alignment: .leading, spacing: 8) {
            SecureField("key", text: $form.key).textContentType(.oneTimeCode)
                .autocorrectionDisabled().textInputAutocapitalization(.never)
                .padding().background(.background, in: RoundedRectangle(cornerRadius: 14))
            if let error = model.error {
                Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.red)
            }
        }
        Button {
            model.join(form.key)
            form.key = ""
        } label: {
            if model.busy { ProgressView().frame(maxWidth: .infinity) }
            else { Text("join_action").frame(maxWidth: .infinity) }
        }.buttonStyle(.borderedProminent).controlSize(.large)
        Button { model.error = nil; form.scanning = true } label: {
            Label("scan", systemImage: "qrcode.viewfinder").frame(maxWidth: .infinity)
        }.buttonStyle(.bordered).controlSize(.large)
        Button { form.key = ""; model.error = nil; model.signingIn = true } label: {
            Label("sign", systemImage: "person.crop.circle").frame(maxWidth: .infinity)
        }.buttonStyle(.bordered).controlSize(.large)
    }

    @ViewBuilder var login: some View {
        Text("sign").font(.title2.bold())
        if let network = model.network {
            Text(verbatim: network).font(.title2)
            Button { model.confirm() } label: { Text("connect").frame(maxWidth: .infinity) }
                .buttonStyle(.borderedProminent).controlSize(.large)
        } else if let approval = model.approval {
            Text("approve")
            Text(approval.code).font(.largeTitle.monospaced().bold()).frame(maxWidth: .infinity)
                .padding(.vertical, 26).background(.background, in: RoundedRectangle(cornerRadius: 18))
            Link(destination: approval.link) { Text("browser").frame(maxWidth: .infinity) }
                .buttonStyle(.borderedProminent).controlSize(.large)
        } else if model.waiting {
            HStack { ProgressView(); Text("wait").foregroundStyle(.secondary) }
        } else {
            Text("approve")
            Button { model.signIn() } label: { Text("browser").frame(maxWidth: .infinity) }
                .buttonStyle(.borderedProminent).controlSize(.large)
        }
        Button("cancel") { model.cancel() }
    }

    @ViewBuilder func status(_ identity: Identity) -> some View {
        let on = model.state == .connected || model.state == .connecting
        let title: LocalizedStringKey = model.state == .connected ? "connected" :
            model.state == .connecting ? "connecting" : model.state == .stopping ? "stopping" : "offline"
        Label(title, systemImage: on ? "lock.shield.fill" : "shield")
            .font(.title.bold()).foregroundStyle(on ? accent : .secondary)
        VStack(spacing: 18) {
            Toggle("connect", isOn: Binding(get: { on }, set: { value in
                if value { Task { await model.connect() } } else { model.stop() }
            })).disabled(model.state == .stopping)
            Divider()
            LabeledContent("node", value: identity.name)
            if let network = identity.displayName {
                LabeledContent("network", value: network)
            }
        }.padding(20).background(.background, in: RoundedRectangle(cornerRadius: 20))
        let detail: LocalizedStringKey = model.state == .connected ? "scope" :
            model.state == .connecting ? "establish" : model.state == .stopping ? "disconnect" : "enable"
        Text(detail).foregroundStyle(.secondary)
        if !on && model.state != .stopping {
            Button("forget", role: .destructive) { confirm = true }
        }
    }
}
