@preconcurrency import AVFoundation
import SwiftUI

struct Scanner: UIViewControllerRepresentable {
    let finish: (String?) -> Void
    func makeUIViewController(context: Context) -> Camera { Camera(finish) }
    func updateUIViewController(_ camera: Camera, context: Context) {}
}

final class Camera: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "camera")
    private var finish: ((String?) -> Void)?
    private lazy var preview = AVCaptureVideoPreviewLayer(session: session)

    init(_ finish: @escaping (String?) -> Void) {
        self.finish = finish
        super.init(nibName: nil, bundle: nil)
    }
    required init?(coder: NSCoder) { nil }

    override func viewDidLoad() {
        super.viewDidLoad()
        preview.videoGravity = .resizeAspectFill
        view.layer.addSublayer(preview)
        Task {
            let output = AVCaptureMetadataOutput()
            guard await AVCaptureDevice.requestAccess(for: .video),
                  let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  session.canAddInput(input), session.canAddOutput(output)
            else { finish?(nil); return }
            guard finish != nil else { return }
            session.addInput(input)
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]
            queue.async { [session] in session.startRunning() }
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview.frame = view.bounds
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        finish = nil
        queue.async { [session] in session.stopRunning() }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
                        from connection: AVCaptureConnection) {
        if let code = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue {
            finish?(code)
            finish = nil
        }
    }
}
