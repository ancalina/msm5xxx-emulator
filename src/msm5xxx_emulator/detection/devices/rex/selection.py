"""Admission and resource arbitration for native device properties."""
from __future__ import annotations
from .block import enabled_controller_layout, has_620_timer_counter_reads

def select_controller(self, detector_image, experimental_c80, source_limit):
    self.rex_a80_plan = None
    self.rex_c80_profile = c80_rex_irq_profile(self.config, experimental_c80 or self.boot_format_nor_profile is not None)
    controller = getattr(self.config, "rex_static_controller_candidate", None)
    if (self.rex_c80_profile is not None and isinstance(controller, dict) and controller.get("vector_source_chain") is not None and (source_limit is None or
        find_rex_static_controller_callback_candidate(detector_image[:source_limit], ram_base=self.config.ram_base, ram_size=self.config.ram_size) != controller)):
        self.rex_c80_profile = None
        self.config.detection_notes.append("REX NOR veneer/copy closure differs from source image")
    self.rex_w1c_profile = w1c_rex_irq_profile(self.config)
    self.rex_stack_w1c_profile = None
    self.rex_stack_corrected_automatic = False
    if self.rex_c80_profile is None and self.rex_w1c_profile is None:
        stack_candidate = qemu_stack_w1c_property(detector_image,self.config)
        self.rex_stack_w1c_profile = stack_candidate
    self.config.rex_static_controller_experimental = (
        self.rex_c80_profile is not None or self.rex_w1c_profile is not None or
        self.rex_stack_w1c_profile is not None
    )
    return (controller,)

def project_controller(self, machine, detector_image):
    layout = enabled_controller_layout(detector_image)
    if layout is not None and layout[0] != 0x03000620:
        return machine
    self.rex_620_timer_counter_reads = (
        layout == (0x03000620, 2) and
        has_620_timer_counter_reads(detector_image)
    )
    if self.rex_620_timer_counter_reads:
        return machine + ',chip-irq-controller=3000620:2'
    irq_route_selected = False
    rex_fields = (self.config.rex_irq_status_address, self.config.rex_irq_enable_address, self.config.rex_irq_arm_address,)
    if getattr(self.config, "rex_basic_irq_profile", None) is not None:
        basic_property, basic_reject = qemu_basic_row0_property(self.config, detector_image)
        if self.rex_c80_profile is not None or self.rex_w1c_profile is not None:
            basic_property, basic_reject = None, "row0-controller-owner-conflict"
        if basic_property is not None:
            machine += "," + basic_property
            irq_route_selected = True
        elif basic_reject is not None:
            self.config.detection_notes.append(
                f"QEMU row0 IRQ rejected: {basic_reject}; native fallback retained"
            )
    elif (self.config.rex_tick_ms == 5 and self.config.rex_irq_mask and all(isinstance(value, int) for value in rex_fields)):
        status, enable, arm = rex_fields
        machine += (
            f",rex-irq={status:x}:{enable:x}:{arm:x}:"
            f"{self.config.rex_irq_mask:x}:"
            f"{self.config.rex_tick_ms * 1_000_000:x}"
        )
        irq_route_selected = True
    if self.rex_c80_profile is not None:
        machine += f",rex-static-c80={self.rex_c80_profile}"
        irq_route_selected = True
    if self.rex_w1c_profile is not None:
        machine += f",rex-irq={self.rex_w1c_profile}"
        irq_route_selected = True
    elif self.rex_stack_w1c_profile is not None:
        machine += f",rex-irq={self.rex_stack_w1c_profile}"
        irq_route_selected = True
        self.config.detection_notes.append("QEMU source-closed stack W1C timer route enabled; "
            "firmware enable/acknowledgement retained, physical cadence approximated at 5 ms")
    if (self.rex_c80_profile is None and self.rex_w1c_profile is None
            and self.rex_stack_w1c_profile is None):
        a80_plan = a80_machine_plan(detector_image, detector_image, self.config)
        a80_property = a80_machine_properties(a80_plan)
        if a80_property:
            self.rex_a80_plan = a80_plan
            machine += a80_property
            irq_route_selected = True
            self.config.detection_notes.append(
                'source-linked A80 timer IRQ enabled; firmware enable/acknowledgement '
                'retained, physical cadence approximated at 5 ms')
    if layout is not None and not irq_route_selected:
        # shortcut: the observed 620 timer route is mask 0x200 at 5 ms; upgrade when another code-selected mask or cadence is decoded.
        machine += ',rex-irq=3000620:3000628:30006e0:200:4c4b40'
    return machine

def loaded_controller_matches(self, loaded, limit, controller):
    if getattr(self, "rex_620_timer_counter_reads", False):
        if type(limit) is not int or not 0 < limit <= len(loaded):
            return False
        source = loaded[:limit]
        return (enabled_controller_layout(source) == (0x03000620, 2) and
                has_620_timer_counter_reads(source) and
                loaded_row_timer_matches(self, loaded, limit))
    if enabled_controller_layout(loaded) is not None:
        return loaded_row_timer_matches(self, loaded, limit)
    return loaded_row_timer_matches(self, loaded, limit) and not (self.rex_c80_profile is not None and isinstance(controller, dict) and (controller.get('vector_source_chain') is not None or
        controller.get('callback_validation_shape') == 'group10-timer-list') and
        find_rex_static_controller_callback_candidate(loaded[:limit], ram_base=self.config.ram_base, ram_size=self.config.ram_size) != controller)

def revalidate_loaded_stack(self, machine, original, loaded):
    if enabled_controller_layout(original) is not None:
        return machine
    if (self.rex_stack_w1c_profile is not None and qemu_stack_w1c_property(original, self.config, loaded=loaded) != self.rex_stack_w1c_profile):
        if self.rex_stack_corrected_automatic:
            raise ValueError('loaded W1C source route changed; refusing automatic controller correction')
        machine = machine.replace(',rex-irq=' + self.rex_stack_w1c_profile, '', 1)
        self.rex_stack_w1c_profile = None
        self.config.detection_notes.append('W1C source IRQ rejected: loaded route changed')
    if self.rex_a80_plan is not None:
        original_property = a80_machine_properties(self.rex_a80_plan)
        loaded_plan = a80_machine_plan(original, loaded, self.config)
        if a80_machine_properties(loaded_plan) != original_property:
            machine = machine.replace(original_property, '', 1)
            self.rex_a80_plan = None
            self.config.detection_notes.append('A80 source IRQ rejected: loaded code changed')
    return machine

REQUIRES = {'loaded_row_timer_matches': ('input.row_timer', 'loaded_row_timer_matches'), 'a80_machine_plan': ('rex.a80_plan', 'machine_plan'),
    'a80_machine_properties': ('rex.a80_plan', 'machine_properties'), 'c80_rex_irq_profile': ('rex.transport_projection', 'c80_rex_irq_profile'), 'find_rex_static_controller_callback_candidate': ('rex.rules',
    'find_rex_static_controller_callback_candidate'), 'qemu_stack_w1c_property': ('rex.transport_projection', 'qemu_stack_w1c_property'),
    'w1c_rex_irq_profile': ('rex.transport_projection', 'w1c_rex_irq_profile'), 'qemu_basic_row0_property': ('rex.transport_projection', 'qemu_basic_row0_property')}
