import * as bounce from 'haraka-plugin-bounce'

const hooks: Array<(...args: any[]) => unknown> = [
  bounce.register,
  bounce.check_null_sender,
  bounce.bounce_spf,
  bounce.create_validation_hash,
  bounce.validate_bounce,
]

const bounced: boolean | undefined = bounce.is_a_bounce.call({}, {})

// @ts-expect-error should_skip needs a connection
bounce.should_skip.call({})

export { hooks, bounced }
