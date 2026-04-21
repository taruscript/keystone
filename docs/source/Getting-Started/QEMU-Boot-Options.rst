QEMU Boot Options
=================

This page describes the available options for configuring and launching Keystone on QEMU.

QEMU Runtime Options
--------------------

The following environment variables control how QEMU is launched via ``make run``:

.. list-table::
   :header-rows: 1
   :widths: 30 20 50

   * - Variable
     - Default
     - Description
   * - ``QEMU_MEM``
     - ``2G``
     - Amount of memory allocated to the QEMU guest.
   * - ``QEMU_SMP``
     - ``4``
     - Number of CPU cores.
   * - ``KEYSTONE_PORT``
     - ``9821``
     - Host port forwarded to guest SSH (port 22).
   * - ``QEMU_USE_BOOTROM``
     - ``0``
     - Set to ``1`` to load a custom bootrom image (``bootrom.bin``) instead of the QEMU default reset vector.
   * - ``QEMU_CTR_FLAGS``
     - ``smstateen=true,...``
     - CPU feature flags passed to QEMU ``-cpu`` option. Includes CTR-related extensions by default.

Example: launching with more memory and a custom port::

  QEMU_MEM=4G KEYSTONE_PORT=10022 make run

Bootrom Build Options
---------------------

The following variables configure how the bootrom is built.
They are passed as environment variables to ``make`` (or to Buildroot via ``KEYSTONE_BOOTROM_*`` variants):

.. list-table::
   :header-rows: 1
   :widths: 40 20 40

   * - Variable
     - Default
     - Description
   * - ``SANCTUM_SM_SIZE`` / ``KEYSTONE_BOOTROM_SM_SIZE``
     - ``0x1ff000``
     - Size of the Security Monitor region measured at boot.
   * - ``BOOTROM_FAST_BOOT`` / ``KEYSTONE_BOOTROM_FAST_BOOT``
     - ``0``
     - Enables fast boot mode (see below).
   * - ``BOOTROM_FAST_BOOT_I_KNOW_WHAT_I_AM_DOING`` / ``KEYSTONE_BOOTROM_FAST_BOOT_I_KNOW_WHAT_I_AM_DOING``
     - ``0``
     - Required acknowledgment flag when fast boot is enabled.

Using a Custom Bootrom with QEMU
---------------------------------

To use the Keystone-built ``bootrom.bin`` instead of QEMU's built-in reset vector::

  QEMU_USE_BOOTROM=1 make run

The bootrom image is read from ``build-generic64/images/bootrom.bin``.

Fast Boot Mode
--------------

.. warning::

  Fast boot mode disables real SM measurement and signing.
  **Remote attestation is invalid** when this mode is used.
  Never deploy a fast boot image to a production environment.

Fast boot skips the SHA3-based SM measurement and Ed25519 signing steps,
filling the SM hash, public key, secret key, and signature with fixed test
values instead. This can speed up iterative development cycles where
attestation correctness is not required.

To enable fast boot, both flags must be set::

  KEYSTONE_BOOTROM_FAST_BOOT=1 \
  KEYSTONE_BOOTROM_FAST_BOOT_I_KNOW_WHAT_I_AM_DOING=1 \
  make -j$(nproc)

Setting only ``KEYSTONE_BOOTROM_FAST_BOOT=1`` will result in a build error.
This two-flag requirement is intentional to prevent accidental use.

Platform and Architecture Options
----------------------------------

These options are shared with the general build system and are listed here for reference.
See :doc:`QEMU-Compile-Sources` for full details.

.. list-table::
   :header-rows: 1
   :widths: 30 20 50

   * - Variable
     - Default
     - Description
   * - ``KEYSTONE_PLATFORM``
     - ``generic``
     - Target platform: ``generic``, ``cva6``, ``hifive_unmatched``, ``mpfs``.
   * - ``KEYSTONE_BITS``
     - ``64``
     - ISA width: ``64`` (RV64) or ``32`` (RV32).
