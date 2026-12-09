from __future__ import annotations
from collections.abc import Callable
import logging
import multiprocessing
from multiprocessing.synchronize import Event as EventClass
import threading

from .cv2x_module import load_cv2xlinklayer
from .cv2x_flow import (
    Cv2xFlow,
    Cv2xSpsConfig,
    GnTxInfo,
    default_flow,
    pppp,
    telux_priority,
    tx_decision,
)
from .link_layer import LinkLayer
from .non_ip import add_non_ip_type, strip_non_ip_type

logger = logging.getLogger(__name__)

# The build of the unit's firmware (prebuilt/<board>/cv2xlinklayer.so); ImportError elsewhere.
CV2XLinkLayer = load_cv2xlinklayer().CV2XLinkLayer


class PythonCV2XLinkLayer(LinkLayer):
    """
    Link Layer to directly send via C-V2X. Uses the Telematics SDK from Qualcomm.
    This link Layer requires the usage of a pre-compiled library
    (``cv2xlinklayer.so``, built from CV2XLinkLayerLibrary). FlexStack ships
    one build per MK6 firmware family and imports the one the unit can load
    (:mod:`flexstack.linklayer.cv2x_module`).

    Flows and priorities follow :mod:`flexstack.linklayer.cv2x_flow` (the same
    policy as the RustFlexstack ``Cv2xLinkLayer``): CAMs take the SPS flow,
    which reserves the largest CAM every 100 ms at the PPPP of the CAM traffic
    class; every other packet (DENM, VAM, ...) takes the event flow; each
    packet carries the IPv6 Traffic Class of its PPPP = TC ID + 1.

    Attributes
    ----------
    receive_callback : Callable[[bytes], None]
        Callback to call when a packet is received.
    link_layer : CV2XLinkLayer
        Link Layer to send and receive C-V2X messages.
    process : multiprocessing.Process
        Process to run the receive function.
    callback_thread : threading.Thread
        Thread to handle callbacks in the main memory space.
    callback_queue : multiprocessing.Queue
        Queue for transferring data between processes for callback execution.
    stop_event : multiprocessing.Event
        Event to signal the process to stop.
    """

    def __init__(
        self,
        receive_callback: Callable[[bytes], None],
        sps_config: Cv2xSpsConfig | None = None,
        classifier: Callable[[GnTxInfo], Cv2xFlow] = default_flow,
    ) -> None:
        """
        Parameters
        ----------
        receive_callback : Callable[[bytes], None]
            Callback to call when a packet is received.
        sps_config : Cv2xSpsConfig | None
            Reservation of the CAM SPS flow (set ``cam_traffic_class_id`` to
            the CA Basic Service traffic class). Defaults to
            ``Cv2xSpsConfig()``: CAM TC 2, 100 ms, 522 octets.
        classifier : Callable[[GnTxInfo], Cv2xFlow]
            Flow of each packet. Defaults to CAMs on SPS, others on the event flow.
        """
        super().__init__(receive_callback)
        self.sps_config = sps_config or Cv2xSpsConfig()
        self.classifier = classifier
        self._warned_sps_priority = False
        try:
            self.link_layer = CV2XLinkLayer(
                self.sps_config.telux_priority(),
                self.sps_config.periodicity_ms,
                self.sps_config.reserved_bytes,
            )
            self.per_packet_priority = True
        except TypeError:
            # A cv2xlinklayer built before the configurable reservation: its
            # SPS flow keeps its built-in size and priority, and packets carry
            # its built-in traffic class.
            logger.warning(
                "cv2xlinklayer has no SPS configuration or per-packet priority: "
                "rebuild it from CV2XLinkLayerLibrary to reserve %d octets at PPPP %d",
                self.sps_config.reserved_bytes,
                pppp(self.sps_config.cam_traffic_class_id),
            )
            self.link_layer = CV2XLinkLayer()
            self.per_packet_priority = False
        self.stop_event = multiprocessing.Event()
        self.callback_queue = multiprocessing.Queue()

        # Process for receiving data
        self.process = multiprocessing.Process(
            target=self.receive_process,
            args=(self.callback_queue, self.stop_event),
            daemon=True,
        )
        self.process.start()

        # Thread for handling callbacks in the main process
        self.callback_thread = threading.Thread(
            target=self.callback_handler_loop, args=(
                self.callback_queue,), daemon=True
        )
        self.callback_thread.start()

    def __del__(self):
        """
        Destructor to ensure the CV2XLinkLayer resource is properly released.
        """
        del self.link_layer

    def send(self, packet: bytes, destination: bytes | None = None) -> None:
        """
        Sends a packet via C-V2X: a CAM on the SPS flow, any other packet on
        the event flow, with the IPv6 Traffic Class of its PPPP.

        Parameters
        ----------
        packet : bytes
            Packet to send.
        destination : bytes | None
            Ignored: the C-V2X library only transmits with the broadcast
            Destination Layer 2 ID.
        """
        del destination
        flow, traffic_class = tx_decision(packet, self.classifier)
        frame = add_non_ip_type(packet)
        if flow is Cv2xFlow.SPS:
            # The modem sends SPS packets at the reservation's priority, set
            # once at flow creation.
            if (
                not self._warned_sps_priority
                and telux_priority(traffic_class) != self.sps_config.telux_priority()
            ):
                logger.warning(
                    "CAM with PPPP %d on an SPS flow reserved at PPPP %d",
                    traffic_class,
                    pppp(self.sps_config.cam_traffic_class_id),
                )
                self._warned_sps_priority = True
            send = self.link_layer.send_sps_flow
        else:
            send = self.link_layer.send_event_mode
        if self.per_packet_priority:
            send(frame, traffic_class)
        else:
            send(frame)

    def receive_process(
        self, callback_queue: multiprocessing.Queue, stop_event: EventClass
    ) -> None:
        """
        Process to receive data from CV2XLinkLayer and place it in the callback queue.

        Parameters
        ----------
        callback_queue : multiprocessing.Queue
            Queue for transferring received data to the main process.
        stop_event : multiprocessing.Event
            Event to signal the process to stop.
        """
        while not stop_event.is_set():
            data = self.link_layer.receive()
            if data:
                # Non-IP Type header: only ETSI-ITS SDUs go to GeoNetworking
                # (ETSI TS 103 836-4-3 clause 6.2).
                packet = strip_non_ip_type(data)
                if packet is not None:
                    callback_queue.put(packet)

    def callback_handler_loop(self, callback_queue: multiprocessing.Queue) -> None:
        """
        Thread loop to handle callbacks from the callback queue.

        Parameters
        ----------
        callback_queue : multiprocessing.Queue
            Queue for transferring received data to the main process.
        """
        while True:
            data = callback_queue.get()
            if data is None:  # Stop signal
                break
            if self.receive_callback:
                try:
                    self.receive_callback(data)
                except NotImplementedError as e:
                    print("Error decoding packet: " + str(e))

    def stop(self) -> None:
        """
        Stops the receive process, callback thread, and cleans up resources.
        """
        # Signal the process to stop
        self.stop_event.set()
        self.process.join()

        # Stop the callback thread
        self.callback_queue.put(None)  # Send a stop signal to the thread
        self.callback_thread.join()
